use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Parses `--fuzz-seconds <N>` / `--fuzz-seconds=<N>` (or `NGINORA_FUZZ_SECONDS`) and corpus
/// paths, replays all seed inputs, and when `fuzz_seconds > 0` runs a bounded pure-Rust
/// mutational fuzzing campaign (`NGN-AUDIT-035`).
pub fn run_fuzz_bin(
    target_name: &str,
    default_corpus: &str,
    max_input_bytes: usize,
    fuzz_fn: fn(&[u8]),
) -> ExitCode {
    let mut fuzz_seconds: u64 = std::env::var("NGINORA_FUZZ_SECONDS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let mut paths_arg: Vec<PathBuf> = Vec::new();
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        if arg == "--fuzz-seconds" {
            let Some(val) = args.next() else {
                eprintln!("{target_name}: --fuzz-seconds requires an integer argument");
                return ExitCode::FAILURE;
            };
            match val.trim().parse::<u64>() {
                Ok(secs) => fuzz_seconds = secs,
                Err(_) => {
                    eprintln!("{target_name}: invalid --fuzz-seconds value '{val}'");
                    return ExitCode::FAILURE;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--fuzz-seconds=") {
            match val.trim().parse::<u64>() {
                Ok(secs) => fuzz_seconds = secs,
                Err(_) => {
                    eprintln!("{target_name}: invalid --fuzz-seconds value '{val}'");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            paths_arg.push(PathBuf::from(arg));
        }
    }

    if paths_arg.is_empty() {
        paths_arg.push(PathBuf::from(default_corpus));
    }

    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for path in paths_arg {
        if path.is_dir() {
            let entries = match std::fs::read_dir(&path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("failed to read corpus dir {}: {err}", path.display());
                    return ExitCode::FAILURE;
                }
            };
            let mut file_paths: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|p| p.is_file())
                .collect();
            file_paths.sort();

            for file_path in file_paths {
                match std::fs::read(&file_path) {
                    Ok(bytes) => {
                        fuzz_fn(&bytes);
                        seeds.push(bytes);
                    }
                    Err(err) => {
                        eprintln!("failed to read {}: {err}", file_path.display());
                        return ExitCode::FAILURE;
                    }
                }
            }
        } else {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    fuzz_fn(&bytes);
                    seeds.push(bytes);
                }
                Err(err) => {
                    eprintln!("failed to read {}: {err}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    let seed_count = seeds.len();
    if fuzz_seconds == 0 {
        println!("{target_name}: replayed {seed_count} corpus file(s) with 0 panics");
        return ExitCode::SUCCESS;
    }

    if seeds.is_empty() {
        seeds.push(Vec::new());
    }

    let mut prng = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x517c_c1b7_2722_0a95, |d| {
            u64::try_from(d.as_nanos() & 0xffff_ffff_ffff_ffff).unwrap_or(0x517c_c1b7_2722_0a95)
        });
    if prng == 0 {
        prng = 0x517c_c1b7_2722_0a95;
    }

    let deadline = Instant::now() + Duration::from_secs(fuzz_seconds);
    let mut iterations: u64 = 0;

    while Instant::now() < deadline {
        let seed_idx =
            usize::try_from(next_prng_u64(&mut prng) % u64::try_from(seeds.len()).unwrap_or(1))
                .unwrap_or(0);
        let mut candidate = seeds.get(seed_idx).cloned().unwrap_or_default();
        if candidate.len() > max_input_bytes {
            candidate.truncate(max_input_bytes);
        }
        mutate_bytes(&mut candidate, &seeds, &mut prng, max_input_bytes);
        fuzz_fn(&candidate);
        iterations = iterations.saturating_add(1);
    }

    println!(
        "{target_name}: replayed {seed_count} corpus file(s) and executed {iterations} mutational fuzz iterations in {fuzz_seconds}s with 0 panics"
    );
    ExitCode::SUCCESS
}

fn next_prng_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn mutate_bytes(buf: &mut Vec<u8>, seeds: &[Vec<u8>], prng: &mut u64, max_len: usize) {
    let ops = 1 + usize::try_from(next_prng_u64(prng) % 4).unwrap_or(0);
    for _ in 0..ops {
        let choice = next_prng_u64(prng) % 5;
        match choice {
            // 0: Bit flip
            0 => {
                if !buf.is_empty() {
                    let len_u64 = u64::try_from(buf.len()).unwrap_or(1).max(1);
                    let idx = usize::try_from(next_prng_u64(prng) % len_u64).unwrap_or(0);
                    let bit = u8::try_from(next_prng_u64(prng) % 8).unwrap_or(0);
                    if let Some(slot) = buf.get_mut(idx) {
                        *slot ^= 1_u8 << bit;
                    }
                }
            }
            // 1: Byte overwrite / interesting boundary byte
            1 => {
                if !buf.is_empty() {
                    let len_u64 = u64::try_from(buf.len()).unwrap_or(1).max(1);
                    let idx = usize::try_from(next_prng_u64(prng) % len_u64).unwrap_or(0);
                    let interesting: [u8; 8] = [0x00, 0x0a, 0x0d, 0x20, 0x2f, 0x7f, 0x80, 0xff];
                    let val = if next_prng_u64(prng).is_multiple_of(2) {
                        let i_idx = usize::try_from(
                            next_prng_u64(prng) % u64::try_from(interesting.len()).unwrap_or(1),
                        )
                        .unwrap_or(0);
                        interesting.get(i_idx).copied().unwrap_or(0)
                    } else {
                        u8::try_from(next_prng_u64(prng) & 0xff).unwrap_or(0)
                    };
                    if let Some(slot) = buf.get_mut(idx) {
                        *slot = val;
                    }
                }
            }
            // 2: Arithmetic delta (+/- 1..=35)
            2 => {
                if !buf.is_empty() {
                    let len_u64 = u64::try_from(buf.len()).unwrap_or(1).max(1);
                    let idx = usize::try_from(next_prng_u64(prng) % len_u64).unwrap_or(0);
                    let delta = u8::try_from(1 + (next_prng_u64(prng) % 35)).unwrap_or(1);
                    let add = next_prng_u64(prng).is_multiple_of(2);
                    if let Some(slot) = buf.get_mut(idx) {
                        *slot = if add {
                            slot.wrapping_add(delta)
                        } else {
                            slot.wrapping_sub(delta)
                        };
                    }
                }
            }
            // 3: Byte insert or delete
            3 => {
                if next_prng_u64(prng).is_multiple_of(2) && buf.len() < max_len {
                    let span_u64 = u64::try_from(buf.len().saturating_add(1))
                        .unwrap_or(1)
                        .max(1);
                    let idx = usize::try_from(next_prng_u64(prng) % span_u64)
                        .unwrap_or(0)
                        .min(buf.len());
                    let val = u8::try_from(next_prng_u64(prng) & 0xff).unwrap_or(0);
                    buf.insert(idx, val);
                } else if !buf.is_empty() {
                    let len_u64 = u64::try_from(buf.len()).unwrap_or(1).max(1);
                    let idx = usize::try_from(next_prng_u64(prng) % len_u64).unwrap_or(0);
                    buf.remove(idx);
                }
            }
            // 4: Cross-seed splice
            _ => {
                if !seeds.is_empty() {
                    let seed_len_u64 = u64::try_from(seeds.len()).unwrap_or(1).max(1);
                    let seed_idx = usize::try_from(next_prng_u64(prng) % seed_len_u64).unwrap_or(0);
                    if let Some(other) = seeds.get(seed_idx)
                        && !other.is_empty()
                    {
                        let cut_self = usize::try_from(
                            next_prng_u64(prng)
                                % u64::try_from(buf.len().saturating_add(1))
                                    .unwrap_or(1)
                                    .max(1),
                        )
                        .unwrap_or(0)
                        .min(buf.len());
                        let cut_other = usize::try_from(
                            next_prng_u64(prng) % u64::try_from(other.len()).unwrap_or(1).max(1),
                        )
                        .unwrap_or(0);
                        buf.truncate(cut_self);
                        if let Some(tail) = other.get(cut_other..) {
                            let avail = max_len.saturating_sub(buf.len());
                            let take = tail.len().min(avail);
                            if let Some(slice) = tail.get(..take) {
                                buf.extend_from_slice(slice);
                            }
                        }
                    }
                }
            }
        }
    }
}
