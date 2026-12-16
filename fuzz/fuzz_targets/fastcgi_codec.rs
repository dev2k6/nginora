#![forbid(unsafe_code)]
#![cfg_attr(feature = "libfuzzer", no_main)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Fuzz target for `nginora-fastcgi` wire protocol framing (`RecordHeader`, `BeginRequestBody`,
//! `EndRequestBody`, `decode_name_value_pairs`, `encode_name_value`, `write_stream_records`)
//! and CGI response header parsing (`parse_cgi_headers`, incremental `CgiHeaderParser`,
//! `http_header_to_cgi_name`).
//!
//! # Running
//! - With `cargo-fuzz` / `libFuzzer`:
//!   `cargo fuzz run fastcgi_codec --features libfuzzer`
//! - Offline corpus replay (no `libfuzzer-sys` required):
//!   `cargo run --manifest-path fuzz/Cargo.toml --bin fastcgi_codec --offline -- fuzz/corpus/fastcgi_codec`
//! - Offline unit/corpus verification:
//!   `cargo test --manifest-path fuzz/Cargo.toml --bin fastcgi_codec --offline`

use std::borrow::Cow;

use bytes::BytesMut;
use nginora_fastcgi::{
    BeginRequestBody, CgiHeaderParser, DEFAULT_MAX_HEADER_BYTES, EndRequestBody, FCGI_HEADER_LEN,
    HeaderParseStep, RecordHeader, RecordType, decode_name_value_pairs, encode_name_value,
    http_header_to_cgi_name, parse_cgi_headers, write_stream_records,
};

/// Upper bound on single fuzz input length (`64 KiB`) to bound memory/time linearly.
const MAX_INPUT_BYTES: usize = 64 * 1024;

/// Core fuzzing harness exercising `nginora-fastcgi` wire codecs and CGI response parsers.
///
/// Invariants checked on every input:
/// 1. Zero panics on arbitrary truncated, malformed, or binary FastCGI records & CGI headers.
/// 2. Any successfully decoded `RecordHeader`, `BeginRequestBody`, `EndRequestBody`, or
///    `decode_name_value_pairs` payload round-trips identically through its encoder.
/// 3. Incremental `CgiHeaderParser::feed` (split across arbitrary chunk boundaries) agrees with
///    single-shot `CgiHeaderParser::feed` on valid header blocks.
pub fn fuzz_input(data: &[u8]) {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    // 1. RecordHeader decode + encode round-trip.
    if let Ok(header) = RecordHeader::decode(data) {
        let mut encoded = BytesMut::with_capacity(FCGI_HEADER_LEN);
        header.encode(&mut encoded);
        assert_eq!(
            RecordHeader::decode(&encoded).ok(),
            Some(header),
            "RecordHeader encode/decode round-trip diverged"
        );
    }

    // 2. BeginRequestBody & EndRequestBody decode + encode round-trip.
    if let Ok(begin) = BeginRequestBody::decode(data) {
        let encoded = begin.encode();
        assert_eq!(
            BeginRequestBody::decode(&encoded).ok(),
            Some(begin),
            "BeginRequestBody encode/decode round-trip diverged"
        );
    }
    if let Ok(end) = EndRequestBody::decode(data) {
        let encoded = end.encode();
        assert_eq!(
            EndRequestBody::decode(&encoded).ok(),
            Some(end),
            "EndRequestBody encode/decode round-trip diverged"
        );
    }

    // 3. FastCGI FCGI_PARAMS name-value pair decoder + encoder round-trip.
    if let Ok(pairs) = decode_name_value_pairs(data) {
        let mut reencoded = BytesMut::with_capacity(data.len());
        let mut all_ok = true;
        for (name, value) in &pairs {
            if encode_name_value(name, value, &mut reencoded).is_err() {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            assert_eq!(
                decode_name_value_pairs(&reencoded).ok(),
                Some(pairs),
                "FCGI_PARAMS encode/decode round-trip diverged"
            );
        }
    }

    // 4. Stream record chunking on bounded payload.
    let mut stream_buf = BytesMut::with_capacity(data.len().saturating_add(32));
    write_stream_records(&mut stream_buf, RecordType::Stdout, 1, data, true);

    // 5. Direct CGI header block parsing + header-name normalization.
    let _ = parse_cgi_headers(data);
    let lossy: Cow<'_, str> = String::from_utf8_lossy(data);
    if let Some(first_line) = lossy.lines().next() {
        let _ = http_header_to_cgi_name(first_line);
    }

    // 6. Incremental CgiHeaderParser: single-shot vs. small split chunks (exercises mid-CRLFCRLF
    //    and mid-header-line boundaries).
    let mut single_parser = CgiHeaderParser::new(DEFAULT_MAX_HEADER_BYTES);
    let single_res = single_parser.feed(data);
    if matches!(single_res, Ok(HeaderParseStep::Incomplete)) {
        let _ = single_parser.finish_eof();
    }

    for chunk_size in [1usize, 3usize, 13usize] {
        let mut inc_parser = CgiHeaderParser::new(DEFAULT_MAX_HEADER_BYTES);
        let mut inc_final: Option<Result<HeaderParseStep, _>> = None;
        for chunk in data.chunks(chunk_size) {
            match inc_parser.feed(chunk) {
                Ok(HeaderParseStep::Incomplete) => {}
                other => {
                    inc_final = Some(other);
                    break;
                }
            }
        }
        if let (
            Ok(HeaderParseStep::Complete {
                head: single_head, ..
            }),
            Some(Ok(HeaderParseStep::Complete { head: inc_head, .. })),
        ) = (&single_res, &inc_final)
        {
            assert_eq!(
                single_head, inc_head,
                "incremental CgiHeaderParser diverged from single-shot feed"
            );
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
        "fastcgi_codec",
        "fuzz/corpus/fastcgi_codec",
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
        let corpus_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus/fastcgi_codec");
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
            b"\x01\x01\x00\x01\x00\x08\x00\x00",
            b"\x00\x01\x01\x00\x00\x00\x00\x00",
            b"\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\x0e\x03REQUEST_METHODGET",
            b"\x80\x00\x00\x04\x01NAMEV",
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
            b"Status: 201 Created\r\nContent-Type: application/json\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n{\"ok\":true}",
            b"Location: /login\nX-Powered-By: PHP/8.3\n\nredirecting",
            b"Status: 999 Invalid\r\nBad Header\r\n\x00: nul\r\n\r\n",
            b"\r\nbody-only",
            b"\nbody-only-lf",
        ];
        for case in cases {
            fuzz_input(case);
        }
    }
}
