#![forbid(unsafe_code)]
#![cfg_attr(feature = "libfuzzer", no_main)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Fuzz target for the JA3/JA4 `ClientHello` scanner and parser (`nginora_waf::tls_fingerprint`),
//! which runs on raw attacker bytes before every downstream TLS handshake.
//!
//! Asserts: zero panics, bounded output shape (`JA3` = 32 hex chars, `JA4` = 36 chars for TCP),
//! `Complete` messages exactly match their declared length, and record re-fragmentation never
//! changes the fingerprint.
//!
//! # Running
//! - With `cargo-fuzz` / `libFuzzer`:
//!   `cargo fuzz run tls_client_hello --features libfuzzer`
//! - Offline corpus replay (seeded with the real-client fixtures):
//!   `cargo run --manifest-path fuzz/Cargo.toml --bin tls_client_hello --offline -- crates/nginora-waf/tests/fixtures/client_hello`
//! - Offline unit/corpus verification:
//!   `cargo test --manifest-path fuzz/Cargo.toml --bin tls_client_hello --offline`

use nginora_waf::tls_fingerprint::{
    ClientHelloScan, TlsFingerprint, parse_client_hello, scan_client_hello,
};

/// Upper bound on single fuzz input length (`64 KiB`, matching `docs/TESTING_STRATEGY.md` §2.3).
const MAX_INPUT_BYTES: usize = 64 * 1024;

fn reframe(msg: &[u8], chunk: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 5 * msg.len().div_ceil(chunk.max(1)));
    for part in msg.chunks(chunk.max(1)) {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&u16::try_from(part.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn fuzz_input(data: &[u8]) {
    let data = data
        .get(..data.len().min(MAX_INPUT_BYTES))
        .unwrap_or_default();
    let direct = TlsFingerprint::from_tcp_prefix(data);

    let ClientHelloScan::Complete(msg) = scan_client_hello(data) else {
        assert!(
            direct.is_none(),
            "fingerprint without a complete ClientHello"
        );
        return;
    };
    let declared = match msg.get(..4) {
        Some(&[0x01, a, b, c]) => (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c),
        _ => usize::MAX,
    };
    assert_eq!(
        declared.saturating_add(4),
        msg.len(),
        "Complete length mismatch"
    );

    let parsed = parse_client_hello(&msg).ok();
    assert_eq!(parsed.is_some(), direct.is_some());
    let Some(fp) = direct else {
        return;
    };
    assert_eq!(fp.ja3.len(), 32);
    assert!(fp.ja3.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(fp.ja4.len(), 36, "{}", fp.ja4);
    assert_eq!(fp.ja4.matches('_').count(), 2);

    // Re-fragmenting the same message into differently sized records is invisible.
    let chunk = usize::from(data.first().copied().unwrap_or(1)).max(1);
    assert_eq!(
        TlsFingerprint::from_tcp_prefix(&reframe(&msg, chunk)).as_ref(),
        Some(&fp)
    );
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
        "tls_client_hello",
        "crates/nginora-waf/tests/fixtures/client_hello",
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
        let corpus_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/nginora-waf/tests/fixtures/client_hello");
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
            b"\x16",
            b"\x16\x03\x01\x00\x00",
            b"\x16\x03\x01\xff\xff\x01",
            b"\x16\x03\x01\x00\x04\x01\x00\x00\x00",
            b"\x16\x03\x01\x00\x04\x01\xff\xff\xff",
            b"\x16\x03\x01\x00\x04\x02\x00\x00\x00",
            b"\x16\x03\x01\x00\x02\x01\x00\x16\x03\x01\x00\x02\x00\x02\xff\xff",
            b"\x80\x2e\x01\x00\x02\x00\x15",
            b"GET / HTTP/1.1\r\n\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n",
            b"\r\n\r\n\x00\r\nQUIT\n",
        ];
        for case in cases {
            fuzz_input(case);
        }
    }
}
