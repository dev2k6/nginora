#![forbid(unsafe_code)]
#![cfg_attr(feature = "libfuzzer", no_main)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Fuzz target for `nginora-router` URI normalization, host normalization, and 16-case
//! `ProxyPassRewriter` (`uri_proxy_pass`).
//!
//! # Running
//! - With `cargo-fuzz` / `libFuzzer`:
//!   `cargo fuzz run uri_proxy_pass --features libfuzzer`
//! - Offline corpus replay (no `libfuzzer-sys` required):
//!   `cargo run --manifest-path fuzz/Cargo.toml --bin uri_proxy_pass --offline -- fuzz/corpus/uri_proxy_pass`
//! - Offline unit/corpus verification:
//!   `cargo test --manifest-path fuzz/Cargo.toml --bin uri_proxy_pass --offline`

use std::borrow::Cow;
use std::sync::OnceLock;

use bytes::BytesMut;
use nginora_config::LocationModifier;
use nginora_router::{
    CompiledProxyPass, LazyVarBag, ProxyPassRewriter, RequestVarContext, VarEngine, VarTables,
    encode_uri_path_into, is_already_clean, normalize_host, normalize_path, normalize_request_uri,
    split_request_target, strip_host_port_and_trailing_dot,
};

/// Upper bound on single fuzz input length to prevent allocator exhaustion on giant inputs.
const MAX_INPUT_BYTES: usize = 64 * 1024;

/// Cached canonical `CompiledProxyPass` rules covering static (no-URI, `/`, `/v2/`, `/v2`, exact)
/// and variable-based (`$backend`, `$backend/$1$is_args$args`) Nginx `proxy_pass` modes.
fn canonical_proxy_rules() -> &'static [CompiledProxyPass] {
    static RULES: OnceLock<Vec<CompiledProxyPass>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, LocationModifier, &str)] = &[
            ("http://up", LocationModifier::Prefix, "/api/"),
            ("http://up/", LocationModifier::Prefix, "/api/"),
            ("http://up/v2/", LocationModifier::Prefix, "/api/"),
            ("http://up/v2", LocationModifier::Prefix, "/api"),
            ("http://up/status", LocationModifier::Exact, "/health"),
            (
                "https://up/nested/",
                LocationModifier::PreferentialPrefix,
                "/static/",
            ),
            ("http://$backend", LocationModifier::Prefix, "/api/"),
            (
                "http://$backend/$1$is_args$args",
                LocationModifier::RegexCaseSensitive,
                "^/v1/(.*)$",
            ),
            ("grpc://grpc_up", LocationModifier::Prefix, "/grpc/"),
        ];
        specs
            .iter()
            .filter_map(|(target, modifier, pattern)| {
                ProxyPassRewriter::compile(target, *modifier, pattern).ok()
            })
            .collect()
    })
}

fn empty_var_tables() -> &'static VarTables {
    static TABLES: OnceLock<VarTables> = OnceLock::new();
    TABLES.get_or_init(VarTables::default)
}

/// Core fuzzing harness exercising URI normalization, path encoding, host normalization,
/// and `ProxyPassRewriter` compilation + rewriting.
///
/// Invariants checked on every input:
/// 1. Zero panics on arbitrary byte sequences (including invalid UTF-8, `%00`, `%ZZ`, `../`).
/// 2. If `is_already_clean(path, merge)` is true, `normalize_path(path, merge)` returns `Ok(path)`.
/// 3. Any normalized URI returned by `normalize_path` never contains an embedded NUL byte.
/// 4. `ProxyPassRewriter::compile` and `ProxyPassRewriter::rewrite` never panic across any
///    `LocationModifier` or arbitrary request target.
pub fn fuzz_input(data: &[u8]) {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    let text: Cow<'_, str> = String::from_utf8_lossy(data);
    let mut lines = text.split('\n');
    let raw_request_uri = lines.next().unwrap_or("");
    let raw_proxy_target = lines.next().unwrap_or("http://upstream/v2/");
    let raw_location_pattern = lines.next().unwrap_or("/api/");
    let raw_host = lines.next().unwrap_or("api.example.com:8443");

    // 1. Exercise target splitting and URI normalization (both merge_slashes modes).
    let split = split_request_target(raw_request_uri);
    let mut encode_buf = BytesMut::with_capacity(split.raw_path.len().min(4096));
    encode_uri_path_into(split.raw_path, &mut encode_buf);

    let mut normalized_uri_for_rewrite = String::from("/");
    let mut normalized_args = String::new();

    for merge_slashes in [true, false] {
        let clean = is_already_clean(split.raw_path, merge_slashes);
        let norm_path = normalize_path(split.raw_path, merge_slashes);

        if clean {
            assert_eq!(
                norm_path.as_deref(),
                Ok(split.raw_path),
                "is_already_clean(true) disagreed with normalize_path"
            );
        }

        if let Ok(ref path) = norm_path {
            assert!(
                !path.as_bytes().contains(&0),
                "normalized path must never contain embedded NUL"
            );
        }

        if let Ok(norm) = normalize_request_uri(raw_request_uri, merge_slashes) {
            assert!(
                !norm.uri.as_bytes().contains(&0),
                "normalized request URI must never contain embedded NUL"
            );
            if merge_slashes {
                normalized_uri_for_rewrite = norm.uri;
                normalized_args = norm.args;
            }
        }
    }

    // 2. Exercise host normalization helpers.
    let _ = strip_host_port_and_trailing_dot(raw_host);
    let normalized_host = normalize_host(raw_host);

    // 3. Build VarEngine for dynamic/static ProxyPassRewriter evaluation.
    let request_headers: Vec<(String, String)> = vec![
        ("host".to_owned(), raw_host.to_owned()),
        ("x-forwarded-for".to_owned(), "203.0.113.10".to_owned()),
    ];
    let ctx = RequestVarContext {
        method: "GET",
        scheme: "https",
        host: &normalized_host,
        http_host: raw_host,
        uri: &normalized_uri_for_rewrite,
        request_uri: raw_request_uri,
        args: &normalized_args,
        server_protocol: "HTTP/1.1",
        remote_addr: "198.51.100.7",
        request_headers: &request_headers,
        ..RequestVarContext::default()
    };

    let mut bag = LazyVarBag::new();
    bag.set_var("backend", "pool_primary:8080");
    let mut vars = VarEngine::new(empty_var_tables(), &ctx, &mut bag);

    // 4. Exercise canonical proxy_pass rules with both rewrite-break=false and true.
    for rule in canonical_proxy_rules() {
        let _ = ProxyPassRewriter::rewrite(rule, raw_request_uri, &mut vars, false);
        let _ = ProxyPassRewriter::rewrite(rule, raw_request_uri, &mut vars, true);
    }

    // 5. Exercise ProxyPassRewriter::compile + rewrite on fuzzed target & location pattern
    //    across all LocationModifier variants.
    let modifiers = [
        LocationModifier::Exact,
        LocationModifier::Prefix,
        LocationModifier::PreferentialPrefix,
        LocationModifier::RegexCaseSensitive,
        LocationModifier::RegexCaseInsensitive,
        LocationModifier::Named,
        LocationModifier::Matchit,
    ];
    for modifier in modifiers {
        if let Ok(compiled) =
            ProxyPassRewriter::compile(raw_proxy_target, modifier, raw_location_pattern)
        {
            let _ = ProxyPassRewriter::rewrite(&compiled, raw_request_uri, &mut vars, false);
            let _ = ProxyPassRewriter::rewrite(&compiled, raw_request_uri, &mut vars, true);
        }
    }
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_input(data);
});

#[cfg(not(feature = "libfuzzer"))]
#[path = "../common/mutator.rs"]
mod mutator;

#[cfg(not(feature = "libfuzzer"))]
fn main() -> std::process::ExitCode {
    mutator::run_fuzz_bin(
        "uri_proxy_pass",
        "fuzz/corpus/uri_proxy_pass",
        MAX_INPUT_BYTES,
        fuzz_input,
    )
}

#[cfg(test)]
mod tests {
    use super::fuzz_input;
    use std::path::PathBuf;

    #[test]
    fn replay_seed_corpus() -> Result<(), Box<dyn std::error::Error>> {
        let corpus_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus/uri_proxy_pass");
        let entries = std::fs::read_dir(&corpus_dir)?;

        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();

        assert!(
            !paths.is_empty(),
            "seed corpus directory must contain at least one seed file"
        );

        for path in paths {
            let bytes = std::fs::read(&path)?;
            fuzz_input(&bytes);
        }
        Ok(())
    }

    #[test]
    fn fuzz_edge_and_binary_inputs() {
        let cases: &[&[u8]] = &[
            b"",
            b"*",
            b"/",
            b"/api/a%2Fb/c?x=1&y=2\nhttp://up/v2/\n/api/\nAPI.EXAMPLE.COM.:443",
            b"/../../etc/passwd\nhttp://up/\n/\n[::1]:8080",
            b"/%2e%2e/%2e%2e/etc/shadow\nhttp://$backend/$1\n^/a/(.*)\nlocalhost",
            b"/%00/nul\nhttps://up\n/\n",
            b"/%ZZ/bad%2\ngrpc://up\n/\nexample.com:99999",
            b"///double//slash/./a/../b/\nhttp://unix:/run/app.sock:/v1/\n/a/\n",
            b"\xff\xfe\x00\nhttp://\xff\n/\xff\n\x80:80",
        ];
        for case in cases {
            fuzz_input(case);
        }
    }
}
