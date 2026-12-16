#![forbid(unsafe_code)]

//! Comprehensive tests for Wave 1a `nginora-waf` deliverables:
//! 1. Async Redis RESP2 distributed rate-limit client (`EVALSHA` + `NOSCRIPT` -> `EVAL`, `AUTH`, `SELECT`, timeouts)
//! 2. Pure-Rust MaxMind `.mmdb` v2 binary reader + synthetic encoder + Country/ASN ACL wiring
//! 3. Structured MIME body parsers (JSON depth 16, form-urlencoded, multipart, XML) & outbound leakage rules (`950100`/`950200`/`950300`)
//! 4. Custom ruleset loader (YAML, JSON, ModSecurity `SecRule`) & Paranoia Level `1..=4` filtering

use std::collections::BTreeMap;
use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nginora_config::{
    DurationSpec, LimitReqDirective, LimitReqZoneConfig, NginoraConfig, RateLimitBackendConfig,
    RateSpec, RuntimeOverlay, SecretString, SizeBytes, WafConfig, WafMode, WafRuleset,
};
use nginora_waf::{
    AsnAcl, AsnDecision, BodyMimeKind, BodyTokenKind, CrsRuleSet, CustomRulesetFormat,
    GCRA_REDIS_LUA_SCRIPT, GcraDecision, MAX_JSON_RECURSION_DEPTH, MmdbLookupResult, MmdbReader,
    REDIS_GCRA_LUA_SCRIPT, RateLimitZoneRegistry, RedisEndpoint, RedisRateLimitClient,
    RequestInspectionInput, ResponseInspectionInput, RuleCategory, Stage1Input, Stage1Reject,
    SyntheticMmdbEntry, WafAction, WafEngine, classify_body_mime, encode_synthetic_mmdb,
    extract_body_tokens, load_custom_ruleset_file, parse_custom_ruleset, parse_json_tokens,
    parse_modsec_secrules, sha1_hex,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn Error>>;

// ============================================================================
// Helpers: Temp File + In-Process Mock RESP2 Redis Server
// ============================================================================

struct TempTestFile {
    path: PathBuf,
}

impl TempTestFile {
    fn create(prefix: &str, ext: &str, bytes: &[u8]) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("nginora_waf_{prefix}_{pid}_{nanos}.{ext}"));
        std::fs::write(&path, bytes)?;
        Ok(Self { path })
    }
}

impl Drop for TempTestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn read_mock_resp_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Option<Vec<Vec<u8>>> {
    let mut header = String::new();
    let n = reader.read_line(&mut header).await.ok()?;
    if n == 0 {
        return None;
    }
    let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await.ok()?;
        let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0_u8; len];
        reader.read_exact(&mut buf).await.ok()?;
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf).await.ok()?;
        args.push(buf);
    }
    Some(args)
}

#[derive(Clone)]
struct MockRedisPolicy {
    expected_user: Option<String>,
    expected_pass: Option<String>,
    expected_db: u32,
    simulate_delay: Option<Duration>,
    auth_count: Arc<AtomicUsize>,
    select_count: Arc<AtomicUsize>,
    evalsha_count: Arc<AtomicUsize>,
    eval_count: Arc<AtomicUsize>,
    script_loaded: Arc<AtomicUsize>,
    request_counter: Arc<AtomicUsize>,
}

async fn spawn_mock_redis(
    policy: MockRedisPolicy,
) -> Result<(u16, tokio::task::JoinHandle<()>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let expected_sha1 = sha1_hex(REDIS_GCRA_LUA_SCRIPT.as_bytes());

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let p = policy.clone();
            let sha = expected_sha1.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut authed = p.expected_pass.is_none();
                let mut selected_db = 0_u32;

                while let Some(args) = read_mock_resp_command(&mut reader).await {
                    let cmd = args
                        .first()
                        .map(|b| String::from_utf8_lossy(b).to_ascii_uppercase())
                        .unwrap_or_default();

                    if let Some(delay) = p.simulate_delay
                        && (cmd == "EVALSHA" || cmd == "EVAL")
                    {
                        tokio::time::sleep(delay).await;
                    }

                    let reply: Vec<u8> = match cmd.as_str() {
                        "AUTH" => {
                            p.auth_count.fetch_add(1, Ordering::SeqCst);
                            let ok = match (&p.expected_user, &p.expected_pass) {
                                (Some(eu), Some(ep)) => {
                                    args.get(1).map(|v| v.as_slice()) == Some(eu.as_bytes())
                                        && args.get(2).map(|v| v.as_slice()) == Some(ep.as_bytes())
                                }
                                (None, Some(ep)) => {
                                    args.get(1).map(|v| v.as_slice()) == Some(ep.as_bytes())
                                }
                                _ => true,
                            };
                            if ok {
                                authed = true;
                                b"+OK\r\n".to_vec()
                            } else {
                                b"-WRONGPASS invalid username-password pair\r\n".to_vec()
                            }
                        }
                        "SELECT" => {
                            p.select_count.fetch_add(1, Ordering::SeqCst);
                            if !authed {
                                b"-NOAUTH Authentication required.\r\n".to_vec()
                            } else if let Some(db) = args
                                .get(1)
                                .and_then(|b| std::str::from_utf8(b).ok())
                                .and_then(|s| s.parse::<u32>().ok())
                            {
                                selected_db = db;
                                b"+OK\r\n".to_vec()
                            } else {
                                b"-ERR invalid DB index\r\n".to_vec()
                            }
                        }
                        "PING" => {
                            if !authed {
                                b"-NOAUTH Authentication required.\r\n".to_vec()
                            } else {
                                b"+PONG\r\n".to_vec()
                            }
                        }
                        "EVALSHA" => {
                            p.evalsha_count.fetch_add(1, Ordering::SeqCst);
                            if !authed || selected_db != p.expected_db {
                                b"-ERR auth or db mismatch\r\n".to_vec()
                            } else {
                                let req_sha = args
                                    .get(1)
                                    .map(|b| String::from_utf8_lossy(b).into_owned())
                                    .unwrap_or_default();
                                if p.script_loaded.load(Ordering::SeqCst) == 0 || req_sha != sha {
                                    b"-NOSCRIPT No matching script. Please use EVAL.\r\n".to_vec()
                                } else {
                                    let dry_run =
                                        args.get(8).and_then(|b| std::str::from_utf8(b).ok())
                                            == Some("1");
                                    let idx = p.request_counter.fetch_add(1, Ordering::SeqCst);
                                    if dry_run {
                                        b"*3\r\n:1\r\n:100000\r\n:1\r\n".to_vec()
                                    } else if idx < 2 {
                                        b"*3\r\n:1\r\n:0\r\n:0\r\n".to_vec()
                                    } else {
                                        b"*3\r\n:0\r\n:250000\r\n:0\r\n".to_vec()
                                    }
                                }
                            }
                        }
                        "EVAL" => {
                            p.eval_count.fetch_add(1, Ordering::SeqCst);
                            if !authed || selected_db != p.expected_db {
                                b"-ERR auth or db mismatch\r\n".to_vec()
                            } else {
                                let script_bytes = args.get(1).map(Vec::as_slice).unwrap_or(&[]);
                                if sha1_hex(script_bytes) == sha {
                                    p.script_loaded.store(1, Ordering::SeqCst);
                                    let idx = p.request_counter.fetch_add(1, Ordering::SeqCst);
                                    if idx < 2 {
                                        b"*3\r\n:1\r\n:0\r\n:0\r\n".to_vec()
                                    } else {
                                        b"*3\r\n:0\r\n:250000\r\n:0\r\n".to_vec()
                                    }
                                } else {
                                    b"-ERR unexpected script payload\r\n".to_vec()
                                }
                            }
                        }
                        _ => b"-ERR unknown command\r\n".to_vec(),
                    };

                    if write_half.write_all(&reply).await.is_err() {
                        break;
                    }
                    let _ = write_half.flush().await;
                }
            });
        }
    });

    Ok((port, handle))
}

// ============================================================================
// 1. Async Redis RESP2 Client Tests
// ============================================================================

#[test]
fn redis_endpoint_url_parsing_and_sha1_vectors() -> TestResult {
    // RFC 3174 SHA-1 test vectors
    assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(GCRA_REDIS_LUA_SCRIPT, REDIS_GCRA_LUA_SCRIPT);

    let ep1 = RedisEndpoint::parse("redis://:s%40cret@127.0.0.1:6379/3")?;
    assert_eq!(ep1.host, "127.0.0.1");
    assert_eq!(ep1.port, 6379);
    assert_eq!(ep1.username, None);
    assert_eq!(
        ep1.password.as_ref().map(SecretString::expose),
        Some("s@cret")
    );
    assert_eq!(ep1.db, 3);
    assert!(format!("{ep1:?}").contains("[REDACTED]"));
    assert!(!format!("{ep1:?}").contains("s@cret"));

    let ep2 = RedisEndpoint::parse("redis://ratelim:aclpass@[::1]:6380/5")?;
    assert_eq!(ep2.host, "::1");
    assert_eq!(ep2.port, 6380);
    assert_eq!(ep2.username.as_deref(), Some("ratelim"));
    assert_eq!(
        ep2.password.as_ref().map(SecretString::expose),
        Some("aclpass")
    );
    assert_eq!(ep2.db, 5);

    let ep3 = RedisEndpoint::parse("redis://redis.internal")?;
    assert_eq!(ep3.port, 6379);
    assert_eq!(ep3.db, 0);

    let ep_tls = RedisEndpoint::parse("rediss://127.0.0.1:6379")?;
    assert!(ep_tls.tls);
    assert_eq!(ep_tls.host, "127.0.0.1");
    assert_eq!(ep_tls.port, 6379);
    assert!(!ep3.tls);
    assert!(RedisEndpoint::parse("http://127.0.0.1:6379").is_err());
    Ok(())
}

#[tokio::test]
async fn redis_resp2_evalsha_noscript_fallback_acl_select_and_fail_policy() -> TestResult {
    let policy = MockRedisPolicy {
        expected_user: Some("rl_user".to_owned()),
        expected_pass: Some("p@ss123".to_owned()),
        expected_db: 2,
        simulate_delay: None,
        auth_count: Arc::new(AtomicUsize::new(0)),
        select_count: Arc::new(AtomicUsize::new(0)),
        evalsha_count: Arc::new(AtomicUsize::new(0)),
        eval_count: Arc::new(AtomicUsize::new(0)),
        script_loaded: Arc::new(AtomicUsize::new(0)),
        request_counter: Arc::new(AtomicUsize::new(0)),
    };
    let (port, server_handle) = spawn_mock_redis(policy.clone()).await?;

    let url = format!("redis://rl_user:p%40ss123@127.0.0.1:{port}/2");
    let client = Arc::new(RedisRateLimitClient::new(&url, Duration::from_millis(500))?);
    client.ping().await?;
    assert_eq!(policy.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(policy.select_count.load(Ordering::SeqCst), 1);

    let mut zones = BTreeMap::new();
    zones.insert(
        "api_rl".to_owned(),
        LimitReqZoneConfig {
            name: "api_rl".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(64 * 1024),
            rate: RateSpec {
                requests: 5,
                period: DurationSpec::from_secs(1),
            },
        },
    );

    let reg = RateLimitZoneRegistry::compile(
        &zones,
        429,
        Some(RateLimitBackendConfig {
            url: SecretString::new(&url),
            prefix: "nginora:rl:".to_owned(),
            timeout: DurationSpec::from_millis(500),
            fail_open: false,
        }),
        None,
    )
    .with_redis_backend()?;
    assert!(reg.has_distributed_client());

    let dir = LimitReqDirective {
        zone: "api_rl".to_owned(),
        burst: 1,
        nodelay: true,
        delay: None,
        dry_run: false,
    };

    // Call 1: EVALSHA -> NOSCRIPT -> automatic EVAL fallback -> Allow!
    let d1 = reg.check_one_async(&dir, "203.0.113.10").await;
    assert_eq!(
        d1,
        GcraDecision::Allow {
            sleep: Duration::ZERO,
            remaining_burst: 1,
        }
    );
    assert_eq!(policy.evalsha_count.load(Ordering::SeqCst), 1);
    assert_eq!(policy.eval_count.load(Ordering::SeqCst), 1);

    // Call 2: EVALSHA hits cached script directly (no extra EVAL)!
    let d2 = reg.check_one_async(&dir, "203.0.113.10").await;
    assert!(d2.is_allowed());
    assert_eq!(policy.evalsha_count.load(Ordering::SeqCst), 2);
    assert_eq!(policy.eval_count.load(Ordering::SeqCst), 1);

    // Call 3: Mock server now rejects with retry_us = 250ms -> Rejected(429)
    let d3 = reg.check_one_async(&dir, "203.0.113.10").await;
    assert_eq!(
        d3,
        GcraDecision::Rejected {
            retry_after: Duration::from_millis(250),
            status: 429,
        }
    );

    // Call 4: dry_run=true returns DryRunWouldReject
    let dry_dir = LimitReqDirective {
        dry_run: true,
        ..dir.clone()
    };
    let d4 = reg.check_one_async(&dry_dir, "203.0.113.10").await;
    assert_eq!(
        d4,
        GcraDecision::DryRunWouldReject {
            retry_after: Duration::from_millis(100),
            status: 429,
        }
    );

    server_handle.abort();

    // Test bounded timeout -> fail_open vs fail_closed against a slow Redis mock.
    let slow_policy = MockRedisPolicy {
        expected_user: None,
        expected_pass: None,
        expected_db: 0,
        simulate_delay: Some(Duration::from_millis(150)),
        auth_count: Arc::new(AtomicUsize::new(0)),
        select_count: Arc::new(AtomicUsize::new(0)),
        evalsha_count: Arc::new(AtomicUsize::new(0)),
        eval_count: Arc::new(AtomicUsize::new(0)),
        script_loaded: Arc::new(AtomicUsize::new(1)),
        request_counter: Arc::new(AtomicUsize::new(0)),
    };
    let (slow_port, slow_handle) = spawn_mock_redis(slow_policy).await?;
    let slow_url = format!("redis://127.0.0.1:{slow_port}/0");

    let reg_open = RateLimitZoneRegistry::compile(
        &zones,
        429,
        Some(RateLimitBackendConfig {
            url: SecretString::new(&slow_url),
            prefix: "nginora:rl:".to_owned(),
            timeout: DurationSpec::from_millis(20),
            fail_open: true,
        }),
        None,
    )
    .with_redis_backend()?;
    // Timeout falls back to local exact GcraTable (allows under rate)!
    assert!(
        reg_open
            .check_one_async(&dir, "198.51.100.44")
            .await
            .is_allowed()
    );

    let reg_closed = RateLimitZoneRegistry::compile(
        &zones,
        503,
        Some(RateLimitBackendConfig {
            url: SecretString::new(&slow_url),
            prefix: "nginora:rl:".to_owned(),
            timeout: DurationSpec::from_millis(20),
            fail_open: false,
        }),
        None,
    )
    .with_redis_backend()?;
    // Timeout under fail_closed rejects with 503!
    assert!(matches!(
        reg_closed.check_one_async(&dir, "198.51.100.45").await,
        GcraDecision::Rejected { status: 503, .. }
    ));

    slow_handle.abort();
    Ok(())
}

// ============================================================================
// 2. Pure-Rust MaxMind `.mmdb` v2 Reader & Country/ASN ACL Tests
// ============================================================================

#[test]
fn mmdb_v2_reader_ipv4_ipv6_all_record_sizes_and_acl_wiring() -> TestResult {
    let entries = vec![
        SyntheticMmdbEntry {
            cidr: "1.1.1.0/24".parse()?,
            record: MmdbLookupResult {
                country_iso: Some("AU".to_owned()),
                country_name: Some("Australia".to_owned()),
                asn: Some(13335),
                as_org: Some("Cloudflare, Inc.".to_owned()),
            },
        },
        SyntheticMmdbEntry {
            cidr: "10.0.0.0/8".parse()?,
            record: MmdbLookupResult {
                country_iso: Some("US".to_owned()),
                country_name: Some("United States".to_owned()),
                asn: Some(64500),
                as_org: Some("Example Corp".to_owned()),
            },
        },
        // Overlapping more-specific CIDR inside 10.0.0.0/8!
        SyntheticMmdbEntry {
            cidr: "10.99.0.0/16".parse()?,
            record: MmdbLookupResult {
                country_iso: Some("KP".to_owned()),
                country_name: Some("Korea, Democratic People's Republic of".to_owned()),
                asn: Some(64599),
                as_org: Some("Blocked ASN".to_owned()),
            },
        },
        SyntheticMmdbEntry {
            cidr: "2001:db8:cafe::/48".parse()?,
            record: MmdbLookupResult {
                country_iso: Some("DE".to_owned()),
                country_name: Some("Germany".to_owned()),
                asn: Some(3320),
                as_org: Some("Deutsche Telekom AG".to_owned()),
            },
        },
    ];

    // Verify all three MMDB v2 record sizes: 24-bit, 28-bit, and 32-bit!
    for record_size in [24_u16, 28, 32] {
        let raw = encode_synthetic_mmdb(6, record_size, &entries)?;
        let reader = Arc::new(MmdbReader::from_bytes(Arc::from(raw))?);
        assert_eq!(reader.metadata().binary_format_major_version, 2);
        assert_eq!(reader.metadata().record_size, record_size);
        assert_eq!(reader.metadata().ip_version, 6);

        let r1 = reader.lookup("1.1.1.1".parse()?).ok_or("missing 1.1.1.1")?;
        assert_eq!(r1.country_iso.as_deref(), Some("AU"));
        assert_eq!(r1.country_name.as_deref(), Some("Australia"));
        assert_eq!(r1.asn, Some(13335));
        assert_eq!(r1.as_org.as_deref(), Some("Cloudflare, Inc."));

        // Dual-stack IPv4-mapped IPv6 canonicalization (`::ffff:1.1.1.1`)
        let r1_mapped = reader
            .lookup("::ffff:1.1.1.1".parse()?)
            .ok_or("missing ::ffff:1.1.1.1")?;
        assert_eq!(r1_mapped, r1);

        // Overlapping prefix check: 10.1.2.3 -> US, 10.99.5.6 -> KP
        assert_eq!(
            reader
                .lookup("10.1.2.3".parse()?)
                .and_then(|r| r.country_iso)
                .as_deref(),
            Some("US")
        );
        assert_eq!(
            reader.lookup("10.99.5.6".parse()?).and_then(|r| r.asn),
            Some(64599)
        );

        // Native IPv6 lookup
        let rv6 = reader
            .lookup("2001:db8:cafe::42".parse()?)
            .ok_or("missing 2001:db8:cafe::42")?;
        assert_eq!(rv6.country_iso.as_deref(), Some("DE"));
        assert_eq!(rv6.country_name.as_deref(), Some("Germany"));
        assert_eq!(rv6.asn, Some(3320));
        assert_eq!(rv6.as_org.as_deref(), Some("Deutsche Telekom AG"));

        // Unmatched IP -> None
        assert_eq!(reader.lookup("192.0.2.1".parse()?), None);
    }

    // Verify pure IPv4 MMDB (`ip_version = 4`) + `from_file` + `AsnAcl` + `WafEngine` Stage-1!
    let v4_entries = vec![
        SyntheticMmdbEntry {
            cidr: "198.51.100.0/24".parse()?,
            record: MmdbLookupResult {
                country_iso: Some("US".to_owned()),
                country_name: Some("United States".to_owned()),
                asn: Some(15169),
                as_org: Some("Google LLC".to_owned()),
            },
        },
        SyntheticMmdbEntry {
            cidr: "203.0.113.0/24".parse()?,
            record: MmdbLookupResult {
                country_iso: Some("RU".to_owned()),
                country_name: Some("Russia".to_owned()),
                asn: Some(65500),
                as_org: Some("Blocked Net".to_owned()),
            },
        },
    ];
    let v4_bytes = encode_synthetic_mmdb(4, 24, &v4_entries)?;
    let tmp_mmdb = TempTestFile::create("geoip", "mmdb", &v4_bytes)?;
    let v4_reader = Arc::new(MmdbReader::from_file(&tmp_mmdb.path)?);
    assert_eq!(v4_reader.lookup("2001:db8::1".parse()?), None);

    let asn_acl = AsnAcl::compile(&[], [65500], None, [*b"KP"]).with_mmdb(v4_reader);
    assert_eq!(
        asn_acl.check("203.0.113.10".parse()?),
        AsnDecision::DenyAsn(65500)
    );
    let full = asn_acl
        .lookup_full("198.51.100.55".parse()?)
        .ok_or("expected lookup_full match")?;
    assert_eq!(full.as_org.as_deref(), Some("Google LLC"));
    assert_eq!(full.country_name.as_deref(), Some("United States"));

    let cfg = NginoraConfig::default();
    let engine = WafEngine::compile_with_extensions(
        &cfg,
        &RuntimeOverlay::default(),
        &[],
        asn_acl,
        None,
        None,
    )?;

    let blocked = engine.evaluate_stage1(&Stage1Input {
        peer_ip: "203.0.113.10".parse()?,
        is_unix_peer: false,
        proxy_protocol_ip: None,
        real_ip_header_value: None,
    });
    assert_eq!(
        blocked.early_reject,
        Some(Stage1Reject::AsnOrGeoDenied {
            status: 403,
            asn: 65500,
        })
    );

    let allowed = engine.evaluate_stage1(&Stage1Input {
        peer_ip: "198.51.100.55".parse()?,
        is_unix_peer: false,
        proxy_protocol_ip: None,
        real_ip_header_value: None,
    });
    assert!(allowed.early_reject.is_none());
    let meta = allowed.asn_meta.ok_or("expected asn_meta")?;
    assert_eq!(meta.asn, 15169);
    assert_eq!(meta.country_str(), Some("US"));

    // Invalid MMDB returns Err without panicking
    assert!(MmdbReader::from_bytes(Arc::from(b"not an mmdb".as_slice())).is_err());

    // Top-level DataKind::Pointer record in data section (simulating MaxMind record deduplication)
    // Build a 1-node IPv4 24-bit MMDB where bit=0 (0.0.0.0/1) points to an inline Map at
    // data offset 0 and bit=1 (128.0.0.0/1) points to a 2-byte Pointer (`0x20, 0x00` -> offset 0).
    let base_bytes = encode_synthetic_mmdb(
        4,
        24,
        &[SyntheticMmdbEntry {
            cidr: "0.0.0.0/1".parse()?,
            record: MmdbLookupResult {
                country_iso: Some("CA".to_owned()),
                country_name: Some("Canada".to_owned()),
                asn: Some(577),
                as_org: Some("Bell Canada".to_owned()),
            },
        }],
    )?;
    let marker = b"\xab\xcd\xefMaxMind.com";
    let marker_pos = base_bytes
        .windows(marker.len())
        .rposition(|w| w == marker)
        .ok_or("missing marker")?;
    // Node 0 is 6 bytes (`0..6`), separator is 16 bytes (`6..22`), data section is `22..marker_pos`.
    let ptr_rel_offset = marker_pos - 22;
    let ptr_record_val = 1_u32 + 16_u32 + u32::try_from(ptr_rel_offset)?;
    let mut patched = Vec::with_capacity(base_bytes.len() + 2);
    patched.extend_from_slice(base_bytes.get(..3).ok_or("node0 left")?);
    // Patch node 0 right edge (128.0.0.0/1) to point to `ptr_rel_offset`
    patched.push(((ptr_record_val >> 16) & 0xFF) as u8);
    patched.push(((ptr_record_val >> 8) & 0xFF) as u8);
    patched.push((ptr_record_val & 0xFF) as u8);
    patched.extend_from_slice(base_bytes.get(6..marker_pos).ok_or("data")?);
    // Append 1-byte-arg Pointer (`ptr_size=0, top_bits=0, offset=0 -> 0x20, 0x00`) at `ptr_rel_offset`
    patched.extend_from_slice(&[0x20, 0x00]);
    patched.extend_from_slice(base_bytes.get(marker_pos..).ok_or("metadata")?);

    let ptr_reader = MmdbReader::from_bytes(Arc::from(patched))?;
    let ptr_hit = ptr_reader
        .lookup("198.51.100.1".parse()?)
        .ok_or("expected lookup through top-level MMDB Pointer")?;
    assert_eq!(ptr_hit.country_iso.as_deref(), Some("CA"));
    assert_eq!(ptr_hit.country_name.as_deref(), Some("Canada"));
    assert_eq!(ptr_hit.asn, Some(577));
    assert_eq!(ptr_hit.as_org.as_deref(), Some("Bell Canada"));

    Ok(())
}

// ============================================================================
// 3. Structured MIME Body Parsers & Outbound Data Leakage Rules
// ============================================================================

#[test]
fn structured_mime_parsers_prevent_json_fp_and_catch_payloads() -> TestResult {
    let crs_strict = CrsRuleSet::compile(&WafRuleset::CrsStrict, &[], &[])?;
    let base = RequestInspectionInput {
        method: "POST",
        uri: "/api/v1/submit",
        host: Some("api.example.com"),
        user_agent: Some("Mozilla/5.0"),
        ..RequestInspectionInput::default()
    };

    // 1. JSON structural punctuation (quotes before `--` or `or true`) must NOT false-positive
    //    even at Paranoia Level 4!
    let benign_json =
        br#"{"comment":"-- not sql","logic":"or true","math":"1+1=2","nested":{"tags":["a","b"]}}"#;
    let eval_benign_json = crs_strict.evaluate_with_content_type(
        &RequestInspectionInput {
            body: Some(benign_json),
            ..base.clone()
        },
        Some("application/json; charset=utf-8"),
        5,
    );
    assert_eq!(
        eval_benign_json.total_score, 0,
        "benign JSON triggered unexpected rules: {:?}",
        eval_benign_json.matches
    );

    // 2. SQLi / XSS inside JSON string values IS caught!
    let sqli_json = br#"{"filter":{"query":"1' UNION SELECT username,password FROM users--"}}"#;
    let eval_sqli_json = crs_strict.evaluate_with_content_type(
        &RequestInspectionInput {
            body: Some(sqli_json),
            ..base.clone()
        },
        Some("application/json"),
        5,
    );
    assert!(eval_sqli_json.threshold_exceeded);
    assert!(eval_sqli_json.matches.iter().any(|m| m.rule_id == 942_100));

    // 3. JSON bounded recursion depth 16 vs depth 17
    let depth16_obj = format!("{}{{\"k\":\"ok\"}}{}", "{\"a\":".repeat(15), "}".repeat(15));
    let parsed_16 = parse_json_tokens(&depth16_obj, MAX_JSON_RECURSION_DEPTH);
    assert!(!parsed_16.depth_exceeded);
    assert_eq!(parsed_16.tokens.len(), 17);

    let depth17_arr = format!("{}\"ok\"{}", "[".repeat(17), "]".repeat(17));
    let parsed_17 = parse_json_tokens(&depth17_arr, MAX_JSON_RECURSION_DEPTH);
    assert!(parsed_17.depth_exceeded);

    // 4. Form-urlencoded isolates cross-parameter boundaries
    let form_body = b"note=/*&payload=1%27+UNION+SELECT+1,2--&end=*/";
    let form_eval = crs_strict.evaluate_with_content_type(
        &RequestInspectionInput {
            body: Some(form_body),
            ..base.clone()
        },
        Some("application/x-www-form-urlencoded"),
        5,
    );
    assert!(form_eval.threshold_exceeded);
    assert!(form_eval.matches.iter().any(|m| m.rule_id == 942_100));

    // 5. Multipart/form-data extracts field names, filenames, and text parts, while skipping binary
    let mp_ct = "multipart/form-data; boundary=BOUND123";
    let mp_body = b"--BOUND123\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"../../etc/passwd\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\nRAWBINARYDATA\r\n--BOUND123\r\nContent-Disposition: form-data; name=\"bio\"\r\nContent-Type: text/plain\r\n\r\nHello <script>alert(1)</script>\r\n--BOUND123--\r\n";
    let parsed_mp = extract_body_tokens(mp_body, Some(mp_ct));
    assert_eq!(parsed_mp.mime_kind, BodyMimeKind::MultipartFormData);
    assert!(
        parsed_mp
            .tokens
            .iter()
            .any(|t| t.kind == BodyTokenKind::FieldName && t.text == "avatar")
    );
    assert!(
        parsed_mp
            .tokens
            .iter()
            .any(|t| t.kind == BodyTokenKind::Filename && t.text == "../../etc/passwd")
    );
    assert!(
        !parsed_mp
            .tokens
            .iter()
            .any(|t| t.text.contains("RAWBINARYDATA"))
    );

    let eval_mp = crs_strict.evaluate_with_content_type(
        &RequestInspectionInput {
            body: Some(mp_body),
            ..base.clone()
        },
        Some(mp_ct),
        5,
    );
    assert!(eval_mp.threshold_exceeded);
    assert!(eval_mp.matches.iter().any(|m| m.rule_id == 930_100));
    assert!(eval_mp.matches.iter().any(|m| m.rule_id == 941_100));

    // 6. XML parser: clean XML scores 0, malicious XML attribute/CDATA/entity triggers CRS
    let clean_xml =
        br#"<?xml version="1.0"?><order id="ORD-9"><item sku="A1">Widget</item></order>"#;
    assert_eq!(
        classify_body_mime(Some("application/xml"), clean_xml),
        BodyMimeKind::Xml
    );
    let eval_clean_xml = crs_strict.evaluate_with_content_type(
        &RequestInspectionInput {
            body: Some(clean_xml),
            ..base.clone()
        },
        Some("application/xml"),
        5,
    );
    assert_eq!(eval_clean_xml.total_score, 0);

    let evil_xml = br#"<?xml version="1.0"?><user role="1' OR '1'='1"><bio><![CDATA[<script>alert(1)</script>]]></bio></user>"#;
    let eval_evil_xml = crs_strict.evaluate_with_content_type(
        &RequestInspectionInput {
            body: Some(evil_xml),
            ..base
        },
        Some("text/xml"),
        5,
    );
    assert!(eval_evil_xml.threshold_exceeded);
    assert!(eval_evil_xml.matches.iter().any(|m| m.rule_id == 942_110));
    assert!(eval_evil_xml.matches.iter().any(|m| m.rule_id == 941_100));

    Ok(())
}

#[test]
fn outbound_response_leakage_rules_950100_950200_950300() -> TestResult {
    let mut cfg = NginoraConfig::default();
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::Block,
        mode_explicit: true,
        ruleset: WafRuleset::CrsCore,
        ..WafConfig::default()
    });
    let engine = WafEngine::from_config(&cfg)?;
    let policy = engine.global_policy();

    // Clean outbound response -> Allow
    let clean_resp = engine.evaluate_response(
        policy,
        &ResponseInspectionInput {
            status: 200,
            content_type: Some("application/json"),
            headers: &[("Content-Type", "application/json")],
            body: Some(br#"{"status":"ok","items":[1,2,3]}"#),
            body_truncated: false,
        },
    );
    assert_eq!(clean_resp.action, WafAction::Allow);
    assert_eq!(clean_resp.crs.total_score, 0);

    // 950100: SQL error leak
    let sql_leak = engine.evaluate_response(
        policy,
        &ResponseInspectionInput {
            status: 500,
            content_type: Some("text/html"),
            headers: &[],
            body: Some(b"Database failure: You have an error in your SQL syntax; check the manual"),
            body_truncated: false,
        },
    );
    assert_eq!(sql_leak.action, WafAction::Block);
    assert_eq!(sql_leak.http_status, 502);
    assert!(
        sql_leak
            .crs
            .matches
            .iter()
            .any(|m| m.rule_id == 950_100 && m.category == RuleCategory::DataLeak)
    );

    // 950200: PHP fatal error / stack trace leak
    let php_leak = engine.evaluate_response(
        policy,
        &ResponseInspectionInput {
            status: 500,
            content_type: Some("text/html"),
            headers: &[],
            body: Some(b"Fatal error: Uncaught Error: Call to undefined function foo() in /var/www/html/index.php on line 42"),
            body_truncated: false,
        },
    );
    assert_eq!(php_leak.action, WafAction::Block);
    assert!(php_leak.crs.matches.iter().any(|m| m.rule_id == 950_200));

    // 950300: PEM private key leak
    let pem_leak = engine.evaluate_response(
        policy,
        &ResponseInspectionInput {
            status: 200,
            content_type: Some("text/plain"),
            headers: &[],
            body: Some(b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"),
            body_truncated: false,
        },
    );
    assert_eq!(pem_leak.action, WafAction::Block);
    assert!(pem_leak.crs.matches.iter().any(|m| m.rule_id == 950_300));

    // Verify outbound rule 950xxx does NOT trigger on inbound request body
    let inbound_eval = policy.crs.evaluate(
        &RequestInspectionInput {
            method: "POST",
            uri: "/support/ticket",
            host: Some("support.example.com"),
            body: Some(b"User saw: You have an error in your SQL syntax"),
            ..RequestInspectionInput::default()
        },
        5,
    );
    assert!(!inbound_eval.matches.iter().any(|m| m.rule_id == 950_100));

    let report = engine.status_report(1_700_000_000);
    assert!(report.rule_hits.contains_key(&950_100));
    assert!(report.rule_hits.contains_key(&950_200));
    assert!(report.rule_hits.contains_key(&950_300));

    Ok(())
}

// ============================================================================
// 4. Custom Ruleset Loader (YAML, JSON, ModSecurity SecRule) & Paranoia 1..=4
// ============================================================================

#[test]
fn custom_ruleset_loader_yaml_json_modsec_and_paranoia_levels() -> TestResult {
    // 1. ModSecurity SecRule parsing (including line continuations & paranoia_level)
    let secrules = r#"
# Block internal admin probes at PL1
SecRule REQUEST_URI|ARGS "@rx (?i)/internal-admin\b" \
    "id:991001,phase:1,deny,status:403,score:5,msg:'Internal admin path blocked'"

# Block prototype pollution only at Paranoia Level 3+
SecRule REQUEST_BODY "@contains __proto__" "id:991002,phase:2,deny,log,status:403,score:5,paranoia_level:3"
"#;
    let parsed_modsec = parse_modsec_secrules(secrules)?;
    assert_eq!(parsed_modsec.len(), 2);

    let sec_file = TempTestFile::create("modsec", "conf", secrules.as_bytes())?;
    let custom_ruleset_ref = WafRuleset::Custom(sec_file.path.to_string_lossy().into_owned());
    let compiled_pl2 = CrsRuleSet::compile(&custom_ruleset_ref, &[], &[])?;
    assert_eq!(compiled_pl2.paranoia_level(), 2);

    // Rule 991001 (PL1) fires at PL2, while 991002 (PL3) is filtered out!
    let hit_admin = compiled_pl2.evaluate(
        &RequestInspectionInput {
            method: "GET",
            uri: "/internal-admin/users",
            host: Some("api.example.com"),
            ..RequestInspectionInput::default()
        },
        5,
    );
    assert!(hit_admin.threshold_exceeded);
    assert!(hit_admin.matches.iter().any(|m| m.rule_id == 991_001));

    let proto_req = RequestInspectionInput {
        method: "POST",
        uri: "/api/settings",
        host: Some("api.example.com"),
        body: Some(br#"{"__proto__":{"admin":true}}"#),
        ..RequestInspectionInput::default()
    };
    let miss_pl2 = compiled_pl2.evaluate(&proto_req, 5);
    assert!(!miss_pl2.matches.iter().any(|m| m.rule_id == 991_002));

    // At Paranoia Level 3, 991002 activates and blocks!
    let compiled_pl3 = CrsRuleSet::from_custom_file(&sec_file.path, Some(3), &[])?;
    assert_eq!(compiled_pl3.paranoia_level(), 3);
    let hit_pl3 = compiled_pl3.evaluate(&proto_req, 5);
    assert!(hit_pl3.threshold_exceeded);
    assert!(hit_pl3.matches.iter().any(|m| m.rule_id == 991_002));

    // 2. YAML ruleset with ruleset-level paranoia_level: 4 and auto-extracted anchors
    let yaml_src = r#"
paranoia_level: 4
rules:
  - id: 992001
    score: 5
    paranoia_level: 4
    targets: ["URI", "QUERY"]
    description: "Block debug trace flag at PL4"
    pattern: "(?i)debug_trace=1"
"#;
    let yaml_loaded = parse_custom_ruleset(yaml_src, CustomRulesetFormat::Yaml)?;
    assert_eq!(yaml_loaded.paranoia_level, Some(4));
    assert_eq!(yaml_loaded.rules.len(), 1);

    let yaml_file = TempTestFile::create("rules", "yaml", yaml_src.as_bytes())?;
    let loaded_from_disk = load_custom_ruleset_file(&yaml_file.path)?;
    assert_eq!(loaded_from_disk.rules.len(), 1);

    // 3. JSON ruleset compiled end-to-end via WafEngine + WafRuleset::Custom("<path>")
    let json_src = r#"{
        "paranoia_level": 3,
        "rules": [
            {
                "id": 993001,
                "severity": "critical",
                "targets": "ALL",
                "pattern": "(?i)evil_custom_sig"
            }
        ]
    }"#;
    let json_file = TempTestFile::create("rules", "json", json_src.as_bytes())?;
    let mut cfg = NginoraConfig::default();
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::Block,
        mode_explicit: true,
        ruleset: WafRuleset::Custom(json_file.path.to_string_lossy().into_owned()),
        ..WafConfig::default()
    });
    let engine = WafEngine::from_config(&cfg)?;
    let custom_eval = engine.global_policy().crs.evaluate(
        &RequestInspectionInput {
            method: "GET",
            uri: "/search",
            query: Some("q=EVIL_CUSTOM_SIG"),
            host: Some("api.example.com"),
            ..RequestInspectionInput::default()
        },
        5,
    );
    assert!(custom_eval.threshold_exceeded);
    assert!(custom_eval.matches.iter().any(|m| m.rule_id == 993_001));

    Ok(())
}
