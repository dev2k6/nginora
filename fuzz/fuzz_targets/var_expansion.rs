#![forbid(unsafe_code)]
#![cfg_attr(feature = "libfuzzer", no_main)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Fuzz target for `nginora-router` variable expansion (`TemplateString`, `VarRef`,
//! `VarTables`, `LazyVarBag`, `VarEngine`, and `compile_header_templates`).
//!
//! # Running
//! - With `cargo-fuzz` / `libFuzzer`:
//!   `cargo fuzz run var_expansion --features libfuzzer`
//! - Offline corpus replay (no `libfuzzer-sys` required):
//!   `cargo run --manifest-path fuzz/Cargo.toml --bin var_expansion --offline -- fuzz/corpus/var_expansion`
//! - Offline unit/corpus verification:
//!   `cargo test --manifest-path fuzz/Cargo.toml --bin var_expansion --offline`

use std::borrow::Cow;
use std::sync::OnceLock;

use bytes::BytesMut;
use nginora_config::{GeoConfig, HeaderDirective, MapConfig, SplitClientsConfig};
use nginora_router::{
    LazyVarBag, RequestVarContext, TemplateString, VarEngine, VarRef, VarTables,
    compile_header_templates, murmur3_x86_32,
};

/// Upper bound on single fuzz input length to prevent allocator exhaustion on giant inputs.
const MAX_INPUT_BYTES: usize = 64 * 1024;

/// Maximum number of fuzzed headers parsed from a single input to bound work linearly.
const MAX_FUZZ_HEADERS: usize = 32;

/// Cached `VarTables` with representative `map` (exact, wildcard hostnames, regex + captures,
/// and cyclic self-reference), `geo` (IPv4/IPv6 CIDR), and `split_clients` tables.
fn fixture_var_tables() -> &'static VarTables {
    static TABLES: OnceLock<VarTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let maps = vec![
            MapConfig {
                source: "$http_upgrade".to_owned(),
                target: "$connection_upgrade".to_owned(),
                hostnames: false,
                default_value: Some("upgrade".to_owned()),
                entries: vec![("".to_owned(), "close".to_owned())],
            },
            MapConfig {
                source: "$host".to_owned(),
                target: "$tenant_tier".to_owned(),
                hostnames: true,
                default_value: Some("free".to_owned()),
                entries: vec![
                    ("api.example.com".to_owned(), "enterprise".to_owned()),
                    ("*.corp.example.com".to_owned(), "business".to_owned()),
                    ("www.example.*".to_owned(), "public".to_owned()),
                    ("~^tenant-([0-9]+)\\.".to_owned(), "t-$1".to_owned()),
                    ("~*staging".to_owned(), "staging-$uri".to_owned()),
                ],
            },
            // Deliberate cycle between $cycle_a and $cycle_b to verify MAX_VAR_EVAL_DEPTH guard.
            MapConfig {
                source: "$cycle_b".to_owned(),
                target: "$cycle_a".to_owned(),
                hostnames: false,
                default_value: Some("a:$cycle_b".to_owned()),
                entries: Vec::new(),
            },
            MapConfig {
                source: "$cycle_a".to_owned(),
                target: "$cycle_b".to_owned(),
                hostnames: false,
                default_value: Some("b:$cycle_a".to_owned()),
                entries: Vec::new(),
            },
        ];

        let geos = vec![GeoConfig {
            source: None,
            target: "$geo_zone".to_owned(),
            default_value: Some("external".to_owned()),
            entries: vec![
                ("127.0.0.0/8".to_owned(), "loopback".to_owned()),
                ("10.0.0.0/8".to_owned(), "internal".to_owned()),
                ("10.10.0.0/16".to_owned(), "internal_dmz".to_owned()),
                ("::1/128".to_owned(), "loopback_v6".to_owned()),
                ("2001:db8::/32".to_owned(), "doc_v6".to_owned()),
            ],
        }];

        let splits = vec![SplitClientsConfig {
            key: "${remote_addr}${uri}".to_owned(),
            target: "$ab_bucket".to_owned(),
            buckets: vec![
                (Some(10.0), "canary".to_owned()),
                (Some(40.0), "beta".to_owned()),
                (None, "stable".to_owned()),
            ],
        }];

        VarTables::compile(&maps, &geos, &splits).unwrap_or_default()
    })
}

/// Core fuzzing harness exercising `TemplateString::compile`, `VarRef::parse`, `VarEngine`,
/// lazy `map`/`geo`/`split_clients` evaluation (including cycle protection), and header templates.
///
/// Invariants checked on every input:
/// 1. Zero panics on arbitrary `$var` / `${var}` / `\$` / header / query / cookie inputs.
/// 2. `TemplateString::is_static()` is consistent with `has_variables()` and `as_static()`.
/// 3. `VarEngine::render_into` and `VarEngine::render_string` produce identical output.
/// 4. Cyclic `map` references terminate cleanly without stack overflow.
pub fn fuzz_input(data: &[u8]) {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    let _ = murmur3_x86_32(data, 0);

    let text: Cow<'_, str> = String::from_utf8_lossy(data);
    let mut lines = text.split('\n');
    let template_raw = lines.next().unwrap_or("");
    let raw_uri = lines.next().unwrap_or("/v1/items?token=abc&mode=fast");
    let raw_host = lines.next().unwrap_or("api.example.com");
    let raw_remote_addr = lines.next().unwrap_or("10.10.1.5");

    let (uri_path, args) = match raw_uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_uri, ""),
    };

    let mut request_headers: Vec<(String, String)> = Vec::new();
    for line in lines.take(MAX_FUZZ_HEADERS) {
        if let Some((name, value)) = line.split_once(':') {
            request_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }

    // 1. Compile template and check static/dynamic classification invariants.
    let tpl = TemplateString::compile(template_raw);
    assert_eq!(tpl.is_static(), !tpl.has_variables());
    if tpl.is_static() {
        assert!(tpl.as_static().is_some());
    } else {
        assert!(tpl.as_static().is_none());
    }

    // Also parse raw input directly as a VarRef.
    let parsed_var = VarRef::parse(template_raw);

    // 2. Build RequestVarContext + LazyVarBag and run VarEngine.
    let ctx = RequestVarContext {
        method: "GET",
        scheme: "https",
        host: raw_host,
        http_host: raw_host,
        uri: uri_path,
        request_uri: raw_uri,
        args,
        server_protocol: "HTTP/2.0",
        remote_addr: raw_remote_addr,
        remote_port: "54321",
        realip_remote_addr: raw_remote_addr,
        server_addr: "127.0.0.1",
        server_port: "443",
        server_name: raw_host,
        request_id: "fuzz-req-0001",
        request_headers: &request_headers,
        sent_headers: &request_headers,
        upstream_headers: &request_headers,
        ..RequestVarContext::default()
    };

    let mut bag = LazyVarBag::new();
    bag.set_var("custom_var", "custom_value");
    bag.set_named_capture("id", "42");
    let mut engine = VarEngine::new(fixture_var_tables(), &ctx, &mut bag);

    let rendered_str = engine.render_string(&tpl);
    let mut buf = BytesMut::with_capacity(64);
    engine.render_into(&tpl, &mut buf);
    assert_eq!(
        rendered_str.as_str(),
        String::from_utf8_lossy(&buf).as_ref(),
        "render_string and render_into must match"
    );

    buf.clear();
    engine.resolve_into(&parsed_var, &mut buf);

    // 3. Exercise lazy tables (including cycle protection) and representative built-ins.
    for var_name in [
        "$request",
        "$uri",
        "$args",
        "$is_args",
        "$host",
        "$proxy_add_x_forwarded_for",
        "$binary_remote_addr",
        "$connection_upgrade",
        "$tenant_tier",
        "$geo_zone",
        "$ab_bucket",
        "$cycle_a",
        "$cycle_b",
        "$arg_token",
        "$cookie_session",
        "$http_x_forwarded_for",
        "$route_param_id",
    ] {
        let _ = engine.get(var_name);
    }

    // 4. Exercise header template compilation on fuzzed header values.
    let directives = vec![HeaderDirective {
        name: "X-Fuzz-Header".to_owned(),
        value: template_raw.to_owned(),
        always: false,
        inherit: false,
    }];
    let _ = compile_header_templates(&directives);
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
        "var_expansion",
        "fuzz/corpus/var_expansion",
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
        let corpus_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus/var_expansion");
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
            b"$scheme://$host$request_uri",
            b"${host}_suffix \\$literal $1 $9 $0 ${unterminated ${}",
            b"$tenant_tier/$geo_zone/$ab_bucket/$cycle_a\n/test?token=123\ntenant-99.example.com\n2001:db8::1\nCookie: session=xyz; a=1\nX-Forwarded-For: 1.2.3.4",
            b"$http_x_custom_header:$arg_q:$cookie_sid\n/a?q=hello&x=\nlocalhost\nnot-an-ip\nX-Custom-Header: val",
            b"$$$$$$$$$${{{}}}\\\\$",
            b"\xff\xfe$uri\x00${host}\n/\xff?a=\x80\n\xfe\n::1\nCookie: \xff=\xfe",
        ];
        for case in cases {
            fuzz_input(case);
        }
    }
}
