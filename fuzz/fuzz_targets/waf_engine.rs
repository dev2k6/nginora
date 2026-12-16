#![forbid(unsafe_code)]
#![cfg_attr(feature = "libfuzzer", no_main)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Fuzz target for `nginora-waf` (OWASP CRS linear-time engine, payload normalizer,
//! MIME/method body gate, IP/CIDR parser, fixed-capacity GCRA rate limiter, and
//! stateless HMAC JS/PoW challenge verifier).
//!
//! # Running
//! - With `cargo-fuzz` / `libFuzzer`:
//!   `cargo fuzz run waf_engine --features libfuzzer`
//! - Offline corpus replay (no `libfuzzer-sys` required):
//!   `cargo run --manifest-path fuzz/Cargo.toml --bin waf_engine --offline -- fuzz/corpus/waf_engine`
//! - Offline unit/corpus verification:
//!   `cargo test --manifest-path fuzz/Cargo.toml --bin waf_engine --offline`

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use nginora_config::{
    DurationSpec, JsChallengeConfig, LimitReqDirective, LimitReqZoneConfig, OnBodyLimit, RateSpec,
    SecretString, SizeBytes, WafConfig, WafMode, WafRuleset,
};
use nginora_waf::{
    CrsRuleSet, GcraTable, JsChallengeEngine, RequestInspectionInput, inspect_body_gate,
    is_safe_return_to, normalize_payload, parse_ip_or_cidr, parse_verify_form_body,
};

/// Upper bound on single fuzz input length (`64 KiB`, matching `docs/TESTING_STRATEGY.md` §2.3).
const MAX_INPUT_BYTES: usize = 64 * 1024;

/// Maximum number of fuzzed headers parsed from a single input to bound work linearly.
const MAX_FUZZ_HEADERS: usize = 32;

fn crs_core() -> Option<&'static CrsRuleSet> {
    static RULES: OnceLock<Option<CrsRuleSet>> = OnceLock::new();
    RULES
        .get_or_init(|| CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[]).ok())
        .as_ref()
}

fn crs_strict() -> Option<&'static CrsRuleSet> {
    static RULES: OnceLock<Option<CrsRuleSet>> = OnceLock::new();
    RULES
        .get_or_init(|| CrsRuleSet::compile(&WafRuleset::CrsStrict, &[], &[]).ok())
        .as_ref()
}

fn gcra_table() -> &'static GcraTable {
    static TABLE: OnceLock<GcraTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        GcraTable::new(&LimitReqZoneConfig {
            key: "$binary_remote_addr".to_owned(),
            name: "fuzz_rl".to_owned(),
            memory_size: SizeBytes(64 * 1024),
            rate: RateSpec {
                requests: 100,
                period: DurationSpec::from_secs(1),
            },
        })
    })
}

fn challenge_engine() -> Option<&'static JsChallengeEngine> {
    static ENGINE: OnceLock<Option<JsChallengeEngine>> = OnceLock::new();
    ENGINE
        .get_or_init(|| {
            JsChallengeEngine::compile(
                &JsChallengeConfig {
                    difficulty: 8,
                    cookie_ttl: DurationSpec::from_secs(1800),
                    secret: Some(SecretString::new("fuzz-static-hmac-secret-key".to_owned())),
                    secret_file: None,
                },
                None,
            )
            .ok()
        })
        .as_ref()
}

/// Core fuzzing harness exercising `nginora-waf` on arbitrary raw HTTP-like payloads.
///
/// Invariants checked on every input:
/// 1. Zero panics on arbitrary headers, URIs, query strings, cookies, and bounded bodies.
/// 2. Guaranteed linear-time execution (ReDoS-free Aho-Corasick + Rust `regex`).
/// 3. Fixed-capacity GCRA rate-limit lookups and JS/PoW challenge verification never panic.
pub fn fuzz_input(data: &[u8]) {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    // Split raw input into optional HTTP head + body on `\r\n\r\n` or `\n\n`.
    let (head_bytes, body_bytes) = split_head_body(data);
    let head_text: Cow<'_, str> = String::from_utf8_lossy(head_bytes);
    let mut lines = head_text.lines();

    // Parse request line (`METHOD /uri?query HTTP/1.1`) or fall back gracefully.
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or(first_line);
    let (uri, query) = match raw_target.split_once('?') {
        Some((u, q)) => (u, Some(q)),
        None => (raw_target, None),
    };

    let mut host: Option<&str> = None;
    let mut user_agent: Option<&str> = None;
    let mut cookies: Option<&str> = None;
    let mut content_type: Option<&str> = None;
    let mut content_encoding: Option<&str> = None;
    let mut xff: Option<&str> = None;
    let mut extra_headers: Vec<(&str, &str)> = Vec::new();

    for line in lines.take(MAX_FUZZ_HEADERS) {
        if let Some((raw_name, raw_val)) = line.split_once(':') {
            let name = raw_name.trim();
            let val = raw_val.trim();
            if name.eq_ignore_ascii_case("host") {
                host = Some(val);
            } else if name.eq_ignore_ascii_case("user-agent") {
                user_agent = Some(val);
            } else if name.eq_ignore_ascii_case("cookie") {
                cookies = Some(val);
            } else if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(val);
            } else if name.eq_ignore_ascii_case("content-encoding") {
                content_encoding = Some(val);
            } else if name.eq_ignore_ascii_case("x-forwarded-for") {
                xff = Some(val);
            } else {
                extra_headers.push((name, val));
            }
        }
    }

    // 1. Exercise payload normalizer directly.
    let _ = normalize_payload(raw_target, false);
    if let Some(q) = query {
        let _ = normalize_payload(q, true);
    }

    // 2. Exercise MIME/method pre-upstream body gate.
    let waf_cfg = WafConfig {
        mode: WafMode::Block,
        mode_explicit: true,
        ruleset: WafRuleset::CrsCore,
        anomaly_threshold: 5,
        inspect_body_limit: SizeBytes(MAX_INPUT_BYTES as u64),
        on_body_limit: OnBodyLimit::InspectPrefix,
        allow_compressed_request_body: true,
        exclude_rules: Vec::new(),
        js_challenge: None,
    };
    let _ = inspect_body_gate(
        &waf_cfg,
        method,
        content_type,
        content_encoding,
        body_bytes.map(|b| b.len() as u64),
    );

    // 3. Exercise OWASP CRS evaluation (`crs_core` + `crs_strict`).
    let req = RequestInspectionInput {
        method,
        uri,
        query,
        host,
        user_agent,
        cookies,
        extra_headers: &extra_headers,
        content_length: body_bytes.map(|b| b.len() as u64),
        body: body_bytes,
        body_truncated: false,
    };
    if let Some(core) = crs_core() {
        let eval = core.evaluate(&req, 5);
        assert_eq!(eval.threshold_exceeded, eval.total_score >= eval.threshold);
    }
    if let Some(strict) = crs_strict() {
        let eval = strict.evaluate(&req, 5);
        assert_eq!(eval.threshold_exceeded, eval.total_score >= eval.threshold);
    }

    // 4. Exercise IP/CIDR parser & fixed-capacity GCRA rate limiter.
    if let Some(xff_val) = xff {
        for item in xff_val.split(',').take(8) {
            let _ = parse_ip_or_cidr(item.trim());
        }
    }
    let rl_directive = LimitReqDirective {
        zone: "fuzz_rl".to_owned(),
        burst: 10,
        nodelay: true,
        delay: None,
        dry_run: false,
    };
    let rl_key = xff.unwrap_or(raw_target);
    let _ = gcra_table().check(rl_key, &rl_directive, 429);

    // 5. Exercise JS/PoW challenge parsers & constant-time verifiers.
    let _ = is_safe_return_to(uri);
    let client_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    if let Some(engine) = challenge_engine() {
        let _ = engine.has_valid_clearance_cookie_at(cookies, client_ip, user_agent, 1_700_000_000);
        if let Some(body) = body_bytes
            && let Some(parsed_form) = parse_verify_form_body(body)
        {
            let _ = engine.verify_submission_at(
                &parsed_form,
                client_ip,
                user_agent.unwrap_or(""),
                true,
                1_700_000_000,
            );
        }
    }
}

fn split_head_body(data: &[u8]) -> (&[u8], Option<&[u8]>) {
    if let Some(pos) = find_subslice(data, b"\r\n\r\n") {
        let head = data.get(..pos).unwrap_or(data);
        let body = data.get(pos.saturating_add(4)..);
        return (head, body);
    }
    if let Some(pos) = find_subslice(data, b"\n\n") {
        let head = data.get(..pos).unwrap_or(data);
        let body = data.get(pos.saturating_add(2)..);
        return (head, body);
    }
    (data, None)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let max_start = haystack.len().saturating_sub(needle.len());
    let mut i = 0;
    while i <= max_start {
        if haystack.get(i..i.saturating_add(needle.len())) == Some(needle) {
            return Some(i);
        }
        i = i.saturating_add(1);
    }
    None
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
        "waf_engine",
        "fuzz/corpus/waf_engine",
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
        let corpus_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus/waf_engine");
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
    fn fuzz_edge_and_adversarial_inputs() {
        let cases: &[&[u8]] = &[
            b"",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"POST /login HTTP/1.1\r\nHost: a.b\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nchallenge_token=1.2.3.4.5&solution_nonce=abc&return_to=//evil.com",
            b"POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n{\"a\":\"' UNION SELECT 1,2,3--\"}",
            b"GET /%00/%252e%252e/etc/passwd HTTP/1.1\r\nUser-Agent: nikto\r\nCookie: __nginora_clearance=v1.9999999999.aa.bb.cc\r\n\r\n<script>alert(1)</script>",
            b"\xff\xfe\x00\x01\n\n\x80\x81\x00%u0027",
        ];
        for case in cases {
            fuzz_input(case);
        }
    }
}
