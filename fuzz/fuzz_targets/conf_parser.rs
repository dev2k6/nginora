#![forbid(unsafe_code)]
#![cfg_attr(feature = "libfuzzer", no_main)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Fuzz target for `nginora-ast` (`.conf` lexer, recursive-descent parser, and formatter)
//! and `nginora-config` (`compile_from_str`).
//!
//! # Running
//! - With `cargo-fuzz` / `libFuzzer`:
//!   `cargo fuzz run conf_parser --features libfuzzer`
//! - Offline corpus replay (no `libfuzzer-sys` required):
//!   `cargo run --manifest-path fuzz/Cargo.toml --bin conf_parser --offline -- fuzz/corpus/conf_parser`
//! - Offline unit/corpus verification:
//!   `cargo test --manifest-path fuzz/Cargo.toml --bin conf_parser --offline`

use std::borrow::Cow;

use nginora_ast::{FileId, format_config, format_str, parse_str};

/// Upper bound on single fuzz input length to prevent allocator exhaustion on giant inputs.
const MAX_INPUT_BYTES: usize = 256 * 1024;

/// Core fuzzing harness exercising `nginora_ast::parse_str`, `format_config`, `format_str`,
/// formatter idempotency, and `nginora_config::compile_from_str`.
///
/// Invariants checked on every input:
/// 1. Zero panics on arbitrary byte sequences (valid UTF-8 or lossy binary bytes).
/// 2. If `parse_str` succeeds, `format_str` must also succeed and match `format_config(&ast)`.
/// 3. Formatting is idempotent: `format_config(&parse_str(&formatted)) == formatted`.
/// 4. `nginora_config::compile_from_str` never panics on any parsed or unparsed input.
pub fn fuzz_input(data: &[u8]) {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    let src: Cow<'_, str> = String::from_utf8_lossy(data);
    let file_id = FileId(0);

    if let Ok(ast) = parse_str(file_id, &src) {
        let formatted = format_config(&ast);

        // `format_str` must agree with `parse_str` + `format_config`.
        let formatted_via_str = format_str(file_id, &src);
        assert_eq!(
            formatted_via_str.as_deref(),
            Ok(formatted.as_str()),
            "format_str diverged from parse_str + format_config"
        );

        // Re-parsing the formatted output must succeed and formatting a second time must be identical.
        if let Ok(reparsed) = parse_str(file_id, &formatted) {
            let formatted_twice = format_config(&reparsed);
            assert_eq!(
                formatted, formatted_twice,
                "formatter is not idempotent on parsed AST"
            );
        }
    }

    // Exercise Stage-1 config IR compilation & validation for zero panics.
    let _ = nginora_config::compile_from_str(&src);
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
        "conf_parser",
        "fuzz/corpus/conf_parser",
        MAX_INPUT_BYTES,
        fuzz_input,
    )
}

#[cfg(test)]
mod tests {
    use super::fuzz_input;
    use std::path::PathBuf;

    #[test]
    fn replay_seed_corpus() -> Result<(), String> {
        let corpus_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus/conf_parser");
        let entries = std::fs::read_dir(&corpus_dir)
            .map_err(|err| format!("seed corpus directory should exist: {err}"))?;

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
            let bytes = std::fs::read(&path)
                .map_err(|err| format!("failed to read seed {}: {err}", path.display()))?;
            fuzz_input(&bytes);
        }
        Ok(())
    }

    #[test]
    fn fuzz_edge_and_binary_inputs() {
        let cases: &[&[u8]] = &[
            b"",
            b"   \n\t\r\n",
            b"# comment only",
            b"events {}",
            b"http{server{listen 80;location ~ ^/u/[0-9]{2,4}$ {return 200 \"ok\";}}}",
            b"return 302 https://example.com/a#frag;",
            b"set $x \"unterminated",
            b"http { server { location / {",
            b"}}}};;;;",
            b"\xff\xfe\x00\x01\x80\x81",
        ];
        for case in cases {
            fuzz_input(case);
        }
    }
}
