//! OWASP CRS-compatible linear-time detection engine (`AhoCorasick` SIMD pre-filter + guaranteed
//! $O(n)$ Rust `regex::Regex`), single-pass zero-copy-fast-path payload normalizer, JSON/HTML5
//! escape decoders, anomaly scoring across Paranoia Levels 1–4, MIME/method pre-upstream body
//! inspection gate, and streaming multi-codec bounded decompressor (`gzip`, `deflate`, `br`, `zstd`).

use std::borrow::Cow;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::Path;

use ahash::AHashSet;
use aho_corasick::{AhoCorasick, MatchKind};
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use nginora_config::{OnBodyLimit, WafConfig, WafMode, WafRuleset};
use regex::Regex;
use regex_syntax::hir::{Class, Hir, HirKind};
use serde::{Deserialize, Serialize};

use crate::WafError;
use crate::mime::{BodyMimeKind, extract_body_tokens, looks_binary_bytes};

/// Maximum inspectable body limit allowed by spec (`1 MiB`).
pub const MAX_INSPECT_BODY_LIMIT_BYTES: usize = 1024 * 1024;

/// Maximum permitted decompression expansion ratio (`10:1`) to prevent zip-bomb DoS.
pub const MAX_DECOMPRESSION_RATIO: usize = 10;

/// Maximum external custom WAF ruleset file/payload size (`4 MiB`).
const MAX_CUSTOM_RULESET_BYTES: usize = 4 * 1024 * 1024;

/// Maximum Zstd decompression window log2 size (`2^23 = 8 MiB`), covering all standard Zstd
/// compression levels (`1..=19`) while rejecting `--long`/multi-hundred-MiB window-bomb frames.
const MAX_ZSTD_WINDOW_LOG: u32 = 23;

// ============================================================================
// Severity, Categories, Targets & Rule Definitions
// ============================================================================

/// OWASP CRS anomaly severity weight (`docs/WAF_ACME_AND_ADMIN_API.md` §1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrsSeverity {
    /// Critical exploit signature (`+5` anomaly score).
    Critical,
    /// High-confidence error signature (`+4` anomaly score).
    Error,
    /// Suspicious anomaly warning (`+3` anomaly score).
    Warning,
    /// Low-severity protocol/probing notice (`+2` anomaly score).
    Notice,
}

impl CrsSeverity {
    /// Returns the numeric CRS anomaly score contribution.
    #[must_use]
    pub const fn score(self) -> u32 {
        match self {
            Self::Critical => 5,
            Self::Error => 4,
            Self::Warning => 3,
            Self::Notice => 2,
        }
    }
}

/// OWASP CRS rule category family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    /// `913xxx`: Automated scanner & exploit path detection.
    Scanner,
    /// `920xxx`: HTTP protocol enforcement & smuggling anomalies.
    Protocol,
    /// `930xxx`: Local File Inclusion (LFI) & path traversal.
    Lfi,
    /// `932xxx`: Remote Command Execution (RCE) / shell / JNDI injection.
    Rce,
    /// `941xxx`: Cross-Site Scripting (XSS).
    Xss,
    /// `942xxx`: SQL Injection (SQLi).
    Sqli,
    /// `950xxx`: Outbound response data leakage (SQL errors, stack traces, private keys).
    DataLeak,
    /// Operator-defined custom signature.
    Custom,
}

/// Bitmask selecting which HTTP request surfaces a [`CustomRuleSpec`] inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleTargets(pub u8);

impl RuleTargets {
    /// Decoded URI path (`$uri`).
    pub const URI: Self = Self(1 << 0);
    /// Raw query string (`$args`).
    pub const QUERY: Self = Self(1 << 1);
    /// Request header names and values.
    pub const HEADERS: Self = Self(1 << 2);
    /// `User-Agent` header.
    pub const USER_AGENT: Self = Self(1 << 3);
    /// `Cookie` header(s).
    pub const COOKIES: Self = Self(1 << 4);
    /// Pre-upstream buffered text/JSON/form/XML/multipart request body.
    pub const BODY: Self = Self(1 << 5);
    /// Outbound HTTP response body (`950xxx` data-leakage inspection).
    pub const RESPONSE_BODY: Self = Self(1 << 6);
    /// Outbound HTTP response headers (`950xxx` header-leakage inspection).
    pub const RESPONSE_HEADERS: Self = Self(1 << 7);

    /// All outbound response surfaces.
    pub const RESPONSE: Self = Self(Self::RESPONSE_BODY.0 | Self::RESPONSE_HEADERS.0);

    /// URI + Query + Body + Cookies (primary user-controlled parameter surfaces).
    pub const PARAMS: Self = Self(Self::URI.0 | Self::QUERY.0 | Self::COOKIES.0 | Self::BODY.0);

    /// All request surfaces (URI, Query, Headers, User-Agent, Cookies, Body).
    pub const ALL: Self = Self(
        Self::URI.0
            | Self::QUERY.0
            | Self::HEADERS.0
            | Self::USER_AGENT.0
            | Self::COOKIES.0
            | Self::BODY.0,
    );

    /// Combines two target bitmasks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if `self` and `other` share at least one target surface.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }
}

/// Declarative specification for a built-in or custom linear-time CRS rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRuleSpec {
    /// Numeric rule ID (e.g., `942100`).
    pub id: u32,
    /// Rule category.
    pub category: RuleCategory,
    /// Anomaly severity weight.
    pub severity: CrsSeverity,
    /// Paranoia level (`1..=4`).
    pub paranoia_level: u8,
    /// Request surfaces inspected by this rule.
    pub targets: RuleTargets,
    /// Human-readable rule summary.
    pub description: String,
    /// Literal anchor substrings feeding the SIMD `AhoCorasick` pre-filter.
    /// At least one anchor must match the normalized input before `pattern` is evaluated.
    pub anchors: Vec<String>,
    /// Linear-time Rust `regex` pattern evaluated only when an anchor hits.
    pub pattern: String,
}

/// Details of a single rule triggered during [`CrsRuleSet::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Matched CRS rule identifier (e.g., `942100`).
    pub rule_id: u32,
    /// Dense rule index within [`CrsRuleSet`] (used for lock-free atomic hit counter updates).
    pub dense_index: usize,
    /// Rule category.
    pub category: RuleCategory,
    /// Rule severity.
    pub severity: CrsSeverity,
    /// Score added by this rule.
    pub score: u32,
    /// Surface where the signature first matched (`"uri"`, `"query"`, `"body"`, `"header_name"`, etc.).
    pub matched_surface: &'static str,
}

/// Borrowed HTTP request fields passed to [`CrsRuleSet::evaluate`].
#[derive(Debug, Clone, Default)]
pub struct RequestInspectionInput<'a> {
    /// HTTP method (`"GET"`, `"POST"`, etc.).
    pub method: &'a str,
    /// Request URI path (e.g., `"/api/v1/users"`).
    pub uri: &'a str,
    /// Optional raw query string without leading `?`.
    pub query: Option<&'a str>,
    /// Optional `Host` / `:authority` header value.
    pub host: Option<&'a str>,
    /// Optional `User-Agent` header value.
    pub user_agent: Option<&'a str>,
    /// Optional raw `Cookie` header value (use [`join_cookie_headers`] when multiple `Cookie`
    /// headers arrive over HTTP/2).
    pub cookies: Option<&'a str>,
    /// Additional `(header_name, header_value)` pairs to inspect (both names and values are scanned).
    pub extra_headers: &'a [(&'a str, &'a str)],
    /// Optional `Content-Length` declared on the request.
    pub content_length: Option<u64>,
    /// Optional pre-upstream buffered body slice (only passed when [`inspect_body_gate`] permits).
    pub body: Option<&'a [u8]>,
    /// Whether `body` was truncated at `inspect_body_limit`.
    pub body_truncated: bool,
}

/// Borrowed HTTP response fields passed to [`CrsRuleSet::evaluate_response`].
#[derive(Debug, Clone, Default)]
pub struct ResponseInspectionInput<'a> {
    /// Upstream HTTP status code (e.g. `200`, `500`).
    pub status: u16,
    /// Optional `Content-Type` header value.
    pub content_type: Option<&'a str>,
    /// Outbound `(header_name, header_value)` pairs.
    pub headers: &'a [(&'a str, &'a str)],
    /// Buffered outbound response body prefix.
    pub body: Option<&'a [u8]>,
    /// Whether `body` was truncated at the inspection limit.
    pub body_truncated: bool,
}

/// Joins multiple HTTP `Cookie` header values (common in HTTP/2 per RFC 9113 §8.2.3) with `"; "`
/// so CRS inspection and clearance verification inspect every cookie (`NGN-SEC-044`).
#[must_use]
pub fn join_cookie_headers<'a, I>(headers: I) -> Option<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut joined = String::new();
    for raw in headers {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push_str("; ");
        }
        joined.push_str(trimmed);
    }
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// Complete anomaly evaluation trace produced by [`CrsRuleSet::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrsEvaluation {
    /// Sum of scores across all matched non-excluded rules.
    pub total_score: u32,
    /// Configured anomaly score threshold.
    pub threshold: u32,
    /// `true` if `total_score >= threshold`.
    pub threshold_exceeded: bool,
    /// Ordered list of triggered rules.
    pub matches: Vec<RuleMatch>,
    /// `true` if the inspected request body exceeded `inspect_body_limit` (`InspectPrefix` mode).
    pub body_truncated: bool,
}

// ============================================================================
// Precompiled Linear-Time OWASP CRS RuleSet
// ============================================================================

#[derive(Debug, Clone)]
struct CompiledRule {
    id: u32,
    dense_index: usize,
    category: RuleCategory,
    severity: CrsSeverity,
    targets: RuleTargets,
    regex: Regex,
}

#[derive(Debug, Clone, Copy)]
struct ProtocolFlags {
    rule_920100_idx: Option<usize>, // Null byte (PL1, Critical=5)
    rule_920280_idx: Option<usize>, // Missing Host (PL1, Warning=3)
    rule_920170_idx: Option<usize>, // GET/HEAD with body (PL2, Error=4)
    rule_920270_idx: Option<usize>, // Invalid ASCII control chars (PL3, Warning=3)
    rule_920350_idx: Option<usize>, // Numeric IP Host header (PL3, Notice=2)
    rule_920450_idx: Option<usize>, // JSON/XML nesting depth limit exceeded (PL3, Warning=3)
}

/// Immutable precompiled OWASP CRS engine combining a single SIMD `AhoCorasick` automaton with
/// linear-time Rust `regex::Regex` verifiers.
#[derive(Debug, Clone)]
pub struct CrsRuleSet {
    paranoia_level: u8,
    ac: AhoCorasick,
    anchor_to_rules: Vec<Vec<usize>>,
    always_eval_rules: Vec<usize>,
    rules: Vec<CompiledRule>,
    rule_catalog: Vec<(u32, RuleCategory, CrsSeverity)>,
    protocol: ProtocolFlags,
}

impl CrsRuleSet {
    /// Compiles a [`CrsRuleSet`] for `ruleset` and `exclude_rules` (defaulting `crs_core` to
    /// Paranoia Level `2` and `crs_strict` to Paranoia Level `4`; for [`WafRuleset::Custom`], loads
    /// external YAML/JSON/ModSecurity `SecRule` files when a file path is provided).
    pub fn compile(
        ruleset: &WafRuleset,
        exclude_rules: &[u32],
        custom_rules: &[CustomRuleSpec],
    ) -> Result<Self, WafError> {
        Self::compile_with_ruleset_paranoia(ruleset, None, exclude_rules, custom_rules)
    }

    /// Compiles a [`CrsRuleSet`] for `ruleset` with an optional explicit `paranoia_level` (`1..=4`).
    pub fn compile_with_ruleset_paranoia(
        ruleset: &WafRuleset,
        paranoia_level: Option<u8>,
        exclude_rules: &[u32],
        custom_rules: &[CustomRuleSpec],
    ) -> Result<Self, WafError> {
        match ruleset {
            WafRuleset::CrsCore => Self::compile_internal(
                paranoia_level.unwrap_or(2),
                exclude_rules,
                custom_rules,
                false,
            ),
            WafRuleset::CrsStrict => Self::compile_internal(
                paranoia_level.unwrap_or(4),
                exclude_rules,
                custom_rules,
                false,
            ),
            WafRuleset::Custom(path_str) => {
                let mut combined = Vec::new();
                let mut file_pl: Option<u8> = None;
                let trimmed = path_str.trim();
                let should_load =
                    !trimmed.is_empty() && (trimmed != "custom" || Path::new(trimmed).exists());
                if should_load {
                    let loaded = load_custom_ruleset_file(Path::new(trimmed))?;
                    file_pl = loaded.paranoia_level;
                    combined.extend(loaded.rules);
                }
                combined.extend_from_slice(custom_rules);
                let pl = paranoia_level.or(file_pl).unwrap_or(2);
                Self::compile_internal(pl, exclude_rules, &combined, true)
            }
        }
    }

    /// Loads and compiles an external YAML, JSON, or ModSecurity `SecRule` file on top of the
    /// built-in CRS catalog.
    pub fn from_custom_file(
        path: &Path,
        paranoia_level: Option<u8>,
        exclude_rules: &[u32],
    ) -> Result<Self, WafError> {
        let loaded = load_custom_ruleset_file(path)?;
        let pl = paranoia_level.or(loaded.paranoia_level).unwrap_or(2);
        Self::compile_internal(pl, exclude_rules, &loaded.rules, true)
    }

    /// Compiles a [`CrsRuleSet`] at an explicit OWASP CRS `paranoia_level` (`1..=4`).
    pub fn compile_with_paranoia(
        paranoia_level: u8,
        exclude_rules: &[u32],
        custom_rules: &[CustomRuleSpec],
    ) -> Result<Self, WafError> {
        Self::compile_internal(paranoia_level, exclude_rules, custom_rules, false)
    }

    fn compile_internal(
        paranoia_level: u8,
        exclude_rules: &[u32],
        custom_rules: &[CustomRuleSpec],
        allow_anchorless_custom: bool,
    ) -> Result<Self, WafError> {
        let pl = paranoia_level.clamp(1, 4);
        let excluded: AHashSet<u32> = exclude_rules.iter().copied().collect();

        let mut rule_catalog: Vec<(u32, RuleCategory, CrsSeverity)> = Vec::new();

        let mut reg_proto = |id: u32, req_pl: u8, sev: CrsSeverity| -> Option<usize> {
            if pl >= req_pl && !excluded.contains(&id) {
                let idx = rule_catalog.len();
                rule_catalog.push((id, RuleCategory::Protocol, sev));
                Some(idx)
            } else {
                None
            }
        };

        let protocol = ProtocolFlags {
            rule_920100_idx: reg_proto(920_100, 1, CrsSeverity::Critical),
            rule_920280_idx: reg_proto(920_280, 1, CrsSeverity::Warning),
            rule_920170_idx: reg_proto(920_170, 2, CrsSeverity::Error),
            rule_920270_idx: reg_proto(920_270, 3, CrsSeverity::Warning),
            rule_920350_idx: reg_proto(920_350, 3, CrsSeverity::Notice),
            rule_920450_idx: reg_proto(920_450, 3, CrsSeverity::Warning),
        };

        let mut all_specs = builtin_crs_specs();
        all_specs.extend_from_slice(custom_rules);

        let mut rules = Vec::new();
        let mut unique_anchors: Vec<String> = Vec::new();
        let mut anchor_to_rules: Vec<Vec<usize>> = Vec::new();
        let mut always_eval_rules: Vec<usize> = Vec::new();

        for spec in all_specs {
            if spec.paranoia_level > pl || excluded.contains(&spec.id) {
                continue;
            }
            if spec.anchors.is_empty() && !allow_anchorless_custom {
                return Err(WafError::InvalidRule {
                    rule_id: spec.id,
                    reason: "CRS rule requires at least one Aho-Corasick anchor".to_owned(),
                });
            }
            let regex = Regex::new(&spec.pattern).map_err(|e| WafError::InvalidRule {
                rule_id: spec.id,
                reason: e.to_string(),
            })?;

            let dense_index = rule_catalog.len();
            rule_catalog.push((spec.id, spec.category, spec.severity));

            let rule_vec_idx = rules.len();
            rules.push(CompiledRule {
                id: spec.id,
                dense_index,
                category: spec.category,
                severity: spec.severity,
                targets: spec.targets,
                regex,
            });

            if spec.anchors.is_empty() {
                always_eval_rules.push(rule_vec_idx);
                continue;
            }

            for raw_anchor in &spec.anchors {
                let lower = raw_anchor.to_ascii_lowercase();
                if let Some(existing_pos) = unique_anchors.iter().position(|a| a == &lower) {
                    if let Some(bucket) = anchor_to_rules.get_mut(existing_pos)
                        && !bucket.contains(&rule_vec_idx)
                    {
                        bucket.push(rule_vec_idx);
                    }
                } else {
                    unique_anchors.push(lower);
                    anchor_to_rules.push(vec![rule_vec_idx]);
                }
            }
        }

        let ac = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&unique_anchors)
            .map_err(|e| WafError::Compilation(format!("Aho-Corasick build error: {e}")))?;

        Ok(Self {
            paranoia_level: pl,
            ac,
            anchor_to_rules,
            always_eval_rules,
            rules,
            rule_catalog,
            protocol,
        })
    }

    /// Returns the active OWASP CRS Paranoia Level (`1..=4`).
    #[must_use]
    pub const fn paranoia_level(&self) -> u8 {
        self.paranoia_level
    }

    /// Returns the catalog of active `(rule_id, category, severity)` indexed by `dense_index`.
    #[must_use]
    pub fn rule_catalog(&self) -> &[(u32, RuleCategory, CrsSeverity)] {
        &self.rule_catalog
    }

    /// Evaluates `req` against all precompiled protocol and pattern rules in linear time.
    #[must_use]
    pub fn evaluate(&self, req: &RequestInspectionInput<'_>, threshold: u32) -> CrsEvaluation {
        let header_ct = req
            .extra_headers
            .iter()
            .find(|&&(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|&(_, v)| v);
        self.evaluate_with_content_type(req, header_ct, threshold)
    }

    /// Evaluates `req` against all precompiled protocol and pattern rules using an explicit
    /// `content_type` for structured MIME body token extraction (`JSON`, form, `multipart`, `XML`).
    #[must_use]
    pub fn evaluate_with_content_type(
        &self,
        req: &RequestInspectionInput<'_>,
        content_type: Option<&str>,
        threshold: u32,
    ) -> CrsEvaluation {
        let mut state = ScanState::default();

        // 1. Structural O(1) / single-scan HTTP Protocol Enforcement (`920xxx`)
        self.check_protocol_rules(req, &mut state.matches, &mut state.total_score);

        // 2. Inspect each active surface through single-pass normalizer -> Aho-Corasick -> Regex,
        //    plus dual-view raw-comment scan when `/*` is present (`NGN-SEC-010`).
        self.scan_surface(req.uri, RuleTargets::URI, "uri", false, &mut state);

        if let Some(q) = req.query
            && !q.is_empty()
        {
            self.scan_surface(q, RuleTargets::QUERY, "query", true, &mut state);
        }

        if let Some(ua) = req.user_agent
            && !ua.is_empty()
        {
            self.scan_surface(
                ua,
                RuleTargets::USER_AGENT.union(RuleTargets::HEADERS),
                "user_agent",
                false,
                &mut state,
            );
        }

        if let Some(cookies) = req.cookies
            && !cookies.is_empty()
        {
            self.scan_surface(cookies, RuleTargets::COOKIES, "cookies", false, &mut state);
        }

        if let Some(host) = req.host
            && !host.is_empty()
        {
            self.scan_surface(host, RuleTargets::HEADERS, "host", false, &mut state);
        }

        // Inspect BOTH header names (`NGN-SEC-044`, e.g. `Acunetix-Product`, `X-Scanner`) and
        // header values, including any extra HTTP/2 `Cookie` header lines.
        for &(name, val) in req.extra_headers {
            if !name.is_empty() {
                self.scan_surface(name, RuleTargets::HEADERS, "header_name", false, &mut state);
            }
            if !val.is_empty() {
                let target = if name.eq_ignore_ascii_case("cookie") {
                    RuleTargets::COOKIES.union(RuleTargets::HEADERS)
                } else {
                    RuleTargets::HEADERS
                };
                self.scan_surface(val, target, "header", false, &mut state);
            }
        }

        if let Some(body_bytes) = req.body
            && !body_bytes.is_empty()
        {
            let parsed = extract_body_tokens(body_bytes, content_type);
            if parsed.depth_exceeded
                && let Some(dense_idx) = self.protocol.rule_920450_idx
            {
                let score = CrsSeverity::Warning.score();
                state.total_score = state.total_score.saturating_add(score);
                state.matches.push(RuleMatch {
                    rule_id: 920_450,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Warning,
                    score,
                    matched_surface: "body",
                });
            }
            match parsed.mime_kind {
                BodyMimeKind::Json
                | BodyMimeKind::FormUrlEncoded
                | BodyMimeKind::MultipartFormData
                | BodyMimeKind::Xml => {
                    let plus_as_space = matches!(parsed.mime_kind, BodyMimeKind::FormUrlEncoded);
                    for tok in &parsed.tokens {
                        self.scan_surface(
                            &tok.text,
                            RuleTargets::BODY,
                            "body",
                            plus_as_space,
                            &mut state,
                        );
                        if parsed.mime_kind != BodyMimeKind::Json
                            && (tok.text.contains("\\u")
                                || tok.text.contains("\\U")
                                || tok.text.contains("\\/"))
                        {
                            let json_decoded = decode_json_escapes(&tok.text);
                            self.scan_surface(
                                json_decoded.as_ref(),
                                RuleTargets::BODY,
                                "body",
                                false,
                                &mut state,
                            );
                        }
                    }
                    if let Some(ref tail) = parsed.fallback_raw_tail {
                        self.scan_surface(
                            tail,
                            RuleTargets::BODY,
                            "body",
                            plus_as_space,
                            &mut state,
                        );
                        if tail.contains("\\u") || tail.contains("\\U") || tail.contains("\\/") {
                            let json_decoded = decode_json_escapes(tail);
                            self.scan_surface(
                                json_decoded.as_ref(),
                                RuleTargets::BODY,
                                "body",
                                false,
                                &mut state,
                            );
                        }
                    }
                }
                BodyMimeKind::PlainText => {
                    let missing_or_empty_ct = content_type.is_none_or(|s| s.trim().is_empty());
                    if !(missing_or_empty_ct && looks_binary_bytes(body_bytes)) {
                        let body_cow = String::from_utf8_lossy(body_bytes);
                        self.scan_surface(&body_cow, RuleTargets::BODY, "body", true, &mut state);
                        if body_cow.contains("\\u")
                            || body_cow.contains("\\U")
                            || body_cow.contains("\\/")
                        {
                            let json_decoded = decode_json_escapes(&body_cow);
                            self.scan_surface(
                                json_decoded.as_ref(),
                                RuleTargets::BODY,
                                "body",
                                false,
                                &mut state,
                            );
                        }
                    }
                }
            }
        }

        CrsEvaluation {
            total_score: state.total_score,
            threshold,
            threshold_exceeded: state.total_score >= threshold,
            matches: state.matches,
            body_truncated: req.body_truncated,
        }
    }

    /// Evaluates outbound HTTP response headers and body against `950xxx` data-leakage rules
    /// (`950100` SQL error leak, `950200` stack trace / PHP fatal leak, `950300` PEM private key leak).
    #[must_use]
    pub fn evaluate_response(
        &self,
        resp: &ResponseInspectionInput<'_>,
        threshold: u32,
    ) -> CrsEvaluation {
        let mut state = ScanState::default();

        for &(name, val) in resp.headers {
            if !name.is_empty() {
                self.scan_normalized_view(
                    &name.to_ascii_lowercase(),
                    RuleTargets::RESPONSE_HEADERS,
                    "response_header_name",
                    &mut state,
                );
            }
            if !val.is_empty() {
                self.scan_normalized_view(
                    &val.to_ascii_lowercase(),
                    RuleTargets::RESPONSE_HEADERS,
                    "response_header",
                    &mut state,
                );
            }
        }

        if let Some(body_bytes) = resp.body
            && !body_bytes.is_empty()
        {
            let body_cow = String::from_utf8_lossy(body_bytes);
            let normalized = normalize_response_body(&body_cow);
            self.scan_normalized_view(
                normalized.as_ref(),
                RuleTargets::RESPONSE_BODY,
                "response_body",
                &mut state,
            );
        }

        CrsEvaluation {
            total_score: state.total_score,
            threshold,
            threshold_exceeded: state.total_score >= threshold,
            matches: state.matches,
            body_truncated: resp.body_truncated,
        }
    }

    fn check_protocol_rules(
        &self,
        req: &RequestInspectionInput<'_>,
        matches: &mut Vec<RuleMatch>,
        total_score: &mut u32,
    ) {
        // 920100: Null byte (%00 or literal \0) in URI, query, Host, header names/values, cookies, or body
        if let Some(dense_idx) = self.protocol.rule_920100_idx {
            let null_in_uri = contains_null_byte_or_encoded(req.uri);
            let null_in_query = req.query.is_some_and(contains_null_byte_or_encoded);
            let null_in_host = req.host.is_some_and(contains_null_byte_or_encoded);
            let null_in_ua = req.user_agent.is_some_and(contains_null_byte_or_encoded);
            let null_in_cookies = req.cookies.is_some_and(contains_null_byte_or_encoded);
            let null_in_headers = req.extra_headers.iter().any(|&(k, v)| {
                contains_null_byte_or_encoded(k) || contains_null_byte_or_encoded(v)
            });
            let null_in_body = req.body.is_some_and(|b| {
                b.contains(&0)
                    || contains_ascii_case_insensitive_bytes(b, b"%00")
                    || contains_ascii_case_insensitive_bytes(b, b"%2500")
                    || contains_ascii_case_insensitive_bytes(b, b"\\u0000")
            });

            let surface = if null_in_uri {
                Some("uri")
            } else if null_in_query {
                Some("query")
            } else if null_in_host {
                Some("host")
            } else if null_in_ua || null_in_headers {
                Some("header")
            } else if null_in_cookies {
                Some("cookies")
            } else if null_in_body {
                Some("body")
            } else {
                None
            };

            if let Some(matched_surface) = surface {
                let score = CrsSeverity::Critical.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_100,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Critical,
                    score,
                    matched_surface,
                });
            }
        }

        // 920280: Request missing Host header
        if let Some(dense_idx) = self.protocol.rule_920280_idx {
            let missing_host = req.host.is_none_or(|h| h.trim().is_empty());
            if missing_host {
                let score = CrsSeverity::Warning.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_280,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Warning,
                    score,
                    matched_surface: "host",
                });
            }
        }

        // 920170: GET or HEAD request with body / non-zero Content-Length
        if let Some(dense_idx) = self.protocol.rule_920170_idx {
            let is_get_or_head =
                req.method.eq_ignore_ascii_case("GET") || req.method.eq_ignore_ascii_case("HEAD");
            let has_body = req.content_length.is_some_and(|len| len > 0)
                || req.body.is_some_and(|b| !b.is_empty());
            if is_get_or_head && has_body {
                let score = CrsSeverity::Error.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_170,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Error,
                    score,
                    matched_surface: "method",
                });
            }
        }

        // 920270: Disallowed ASCII control characters in URI, Query, or Host (Paranoia Level 3+)
        if let Some(dense_idx) = self.protocol.rule_920270_idx {
            let bad_uri = has_disallowed_control_chars(req.uri);
            let bad_query = req.query.is_some_and(has_disallowed_control_chars);
            let bad_host = req.host.is_some_and(has_disallowed_control_chars);
            if bad_uri || bad_query || bad_host {
                let score = CrsSeverity::Warning.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_270,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Warning,
                    score,
                    matched_surface: if bad_uri {
                        "uri"
                    } else if bad_query {
                        "query"
                    } else {
                        "host"
                    },
                });
            }
        }

        // 920350: Host header is a raw numeric IPv4/IPv6 address (Paranoia Level 3+)
        if let Some(dense_idx) = self.protocol.rule_920350_idx
            && let Some(host) = req.host
        {
            let host_no_port = strip_host_port(host.trim());
            if !host_no_port.is_empty() && host_no_port.parse::<std::net::IpAddr>().is_ok() {
                let score = CrsSeverity::Notice.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_350,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Notice,
                    score,
                    matched_surface: "host",
                });
            }
        }
    }

    #[inline]
    fn scan_surface(
        &self,
        raw: &str,
        surface_target: RuleTargets,
        surface_name: &'static str,
        plus_as_space: bool,
        state: &mut ScanState,
    ) {
        let normalized = normalize_payload(raw, plus_as_space);
        self.scan_normalized_view(normalized.as_ref(), surface_target, surface_name, state);

        // Dual-view scan (`NGN-SEC-010`): if the decoded payload contained `/*`, also scan a
        // comment-preserving normalized view so non-SQL payloads placed inside short `/* ... */`
        // spans can never be hidden by SQL comment stripping.
        if may_contain_block_comment_open(raw) {
            let raw_view = normalize_payload_internal(raw, plus_as_space, false);
            if raw_view.as_ref() != normalized.as_ref() {
                self.scan_normalized_view(raw_view.as_ref(), surface_target, surface_name, state);
            }
        }
    }

    #[inline]
    fn scan_normalized_view(
        &self,
        view: &str,
        surface_target: RuleTargets,
        surface_name: &'static str,
        state: &mut ScanState,
    ) {
        for mat in self.ac.find_overlapping_iter(view) {
            let pat_id = mat.pattern().as_usize();
            let Some(candidate_indices) = self.anchor_to_rules.get(pat_id) else {
                continue;
            };
            for &rule_idx in candidate_indices {
                self.eval_candidate_rule(rule_idx, view, surface_target, surface_name, state);
            }
        }

        for &rule_idx in &self.always_eval_rules {
            self.eval_candidate_rule(rule_idx, view, surface_target, surface_name, state);
        }
    }

    #[inline]
    fn eval_candidate_rule(
        &self,
        rule_idx: usize,
        view: &str,
        surface_target: RuleTargets,
        surface_name: &'static str,
        state: &mut ScanState,
    ) {
        if is_rule_already_matched(
            rule_idx,
            state.matched_mask_lo,
            state.matched_overflow.as_ref(),
        ) {
            return;
        }
        let Some(rule) = self.rules.get(rule_idx) else {
            return;
        };
        if !rule.targets.intersects(surface_target) {
            return;
        }
        if rule.regex.is_match(view) {
            mark_rule_matched(
                rule_idx,
                &mut state.matched_mask_lo,
                &mut state.matched_overflow,
            );
            let score = rule.severity.score();
            state.total_score = state.total_score.saturating_add(score);
            state.matches.push(RuleMatch {
                rule_id: rule.id,
                dense_index: rule.dense_index,
                category: rule.category,
                severity: rule.severity,
                score,
                matched_surface: surface_name,
            });
        }
    }
}

#[derive(Default)]
struct ScanState {
    matched_mask_lo: u128,
    matched_overflow: Option<AHashSet<usize>>,
    matches: Vec<RuleMatch>,
    total_score: u32,
}

#[inline]
fn is_rule_already_matched(
    rule_idx: usize,
    mask_lo: u128,
    overflow: Option<&AHashSet<usize>>,
) -> bool {
    if rule_idx < 128 {
        (mask_lo & (1_u128 << rule_idx)) != 0
    } else {
        overflow.is_some_and(|set| set.contains(&rule_idx))
    }
}

#[inline]
fn mark_rule_matched(rule_idx: usize, mask_lo: &mut u128, overflow: &mut Option<AHashSet<usize>>) {
    if rule_idx < 128 {
        *mask_lo |= 1_u128 << rule_idx;
    } else {
        overflow.get_or_insert_with(AHashSet::new).insert(rule_idx);
    }
}

// ============================================================================
// Linear-Time $O(n)$ Anti-Evasion Normalizer (`NGN-SEC-010`, `026`, `044`)
// ============================================================================

/// Normalizes untrusted input for WAF inspection in guaranteed linear $O(n)$ time:
/// - Zero-copy borrowed fast path when input is already clean lowercase ASCII with no encodings.
/// - Up to 2 passes of URL percent-decoding (`%XX`, `%u00XX`, and `+` -> space in query/form).
/// - HTML5 named & zero-padded/semicolon-optional numeric character entity decoding.
/// - MySQL conditional comment unwrapping (`/*!50000UNION*/` -> ` union `) so inner SQL executes
///   through CRS rules (`NGN-SEC-010`).
/// - Strictly bounded (`<= 64` bytes, non-delimiter-crossing) single-cursor $O(n)$ SQL inline
///   comment collapsing (`UN/**/ION` -> `union`, `/*comment*/` -> space) (`NGN-SEC-010`, `026`).
/// - Whitespace collapsing and ASCII lowercasing.
#[must_use]
pub fn normalize_payload(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    normalize_payload_internal(input, plus_as_space, true)
}

fn normalize_payload_internal(
    input: &str,
    plus_as_space: bool,
    strip_sql_comments: bool,
) -> Cow<'_, str> {
    if is_already_normalized(input, plus_as_space) {
        return Cow::Borrowed(input);
    }

    let pass1 = url_decode_once(input, plus_as_space);
    let pass2 = if pass1.contains('%') {
        Cow::Owned(url_decode_once(&pass1, false).into_owned())
    } else {
        pass1
    };

    let html_decoded = if pass2.contains('&') {
        Cow::Owned(decode_html_entities(&pass2))
    } else {
        pass2
    };

    let bytes = html_decoded.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i: usize = 0;
    let mut prev_was_space = false;

    // Monotonic forward-only cursor for `*/` searches guarantees strictly O(n) total work
    // across the entire payload even on 64 KiB of repeated unclosed `/*/*/*...` (NGN-SEC-026)!
    let mut searched_up_to: usize = 0;
    let mut cached_close_pos: Option<usize> = None;
    let mut no_more_comment_close = false;
    let mut unwrapped_mysql_depth: u32 = 0;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };

        if strip_sql_comments && b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
            // 1. MySQL / MariaDB executable conditional comment `/*! ... */` or `/*!50000 ... */`:
            //    NEVER erase inner SQL — unwrap opening `/*!` + up to 5 version digits!
            if bytes.get(i.saturating_add(2)) == Some(&b'!') {
                let mut cursor = i.saturating_add(3);
                let mut digits: u8 = 0;
                while digits < 5 && bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
                    cursor = cursor.saturating_add(1);
                    digits = digits.saturating_add(1);
                }
                if !prev_was_space && !out.is_empty() {
                    out.push(' ');
                    prev_was_space = true;
                }
                unwrapped_mysql_depth = unwrapped_mysql_depth.saturating_add(1);
                i = cursor;
                continue;
            }

            // 2. Bounded (`<= 64` bytes, non-delimiter) SQL block comment `/* ... */`
            if !no_more_comment_close {
                let c_start = i.saturating_add(2);
                if cached_close_pos.is_none_or(|pos| pos < c_start) {
                    let scan_from = searched_up_to.max(c_start);
                    match find_next_comment_close_from(bytes, scan_from) {
                        Some(abs_pos) => {
                            cached_close_pos = Some(abs_pos);
                            searched_up_to = abs_pos.saturating_add(2);
                        }
                        None => {
                            cached_close_pos = None;
                            searched_up_to = len;
                            no_more_comment_close = true;
                        }
                    }
                }

                if let Some(close_pos) = cached_close_pos {
                    let comment_len = close_pos.saturating_sub(c_start);
                    let comment_body = bytes.get(c_start..close_pos).unwrap_or(&[]);
                    if !comment_body.iter().copied().any(is_comment_span_breaker) {
                        let after_close = close_pos.saturating_add(2);
                        let prev_alpha = out.as_bytes().last().is_some_and(u8::is_ascii_alphabetic);
                        let next_alpha =
                            bytes.get(after_close).is_some_and(u8::is_ascii_alphabetic);

                        if comment_len == 0 && prev_alpha && next_alpha {
                            // `UN/**/ION` -> splice directly into `union`
                        } else if !prev_was_space && !out.is_empty() {
                            out.push(' ');
                            prev_was_space = true;
                        }
                        i = after_close;
                        continue;
                    }
                }
            }
        }

        // Unwrap matching `*/` closing delimiter from `/*! ... */` into whitespace.
        if strip_sql_comments
            && unwrapped_mysql_depth > 0
            && b == b'*'
            && bytes.get(i.saturating_add(1)) == Some(&b'/')
        {
            unwrapped_mysql_depth = unwrapped_mysql_depth.saturating_sub(1);
            if !prev_was_space && !out.is_empty() {
                out.push(' ');
                prev_was_space = true;
            }
            i = i.saturating_add(2);
            continue;
        }

        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
            if !prev_was_space {
                out.push(' ');
                prev_was_space = true;
            }
            i = i.saturating_add(1);
            continue;
        }

        prev_was_space = false;
        if b.is_ascii() {
            out.push(char::from(b.to_ascii_lowercase()));
            i = i.saturating_add(1);
        } else {
            if let Some(rest) = html_decoded.get(i..)
                && let Some(ch) = rest.chars().next()
            {
                for lower_ch in ch.to_lowercase() {
                    out.push(lower_ch);
                }
                i = i.saturating_add(ch.len_utf8());
                continue;
            }
            i = i.saturating_add(1);
        }
    }

    Cow::Owned(out)
}

#[inline]
const fn is_comment_span_breaker(b: u8) -> bool {
    b == b'&'
}

#[inline]
fn find_next_comment_close_from(haystack: &[u8], start: usize) -> Option<usize> {
    if haystack.len() < 2 || start > haystack.len().saturating_sub(2) {
        return None;
    }
    let max_pos = haystack.len().saturating_sub(2);
    let mut pos = start;
    while pos <= max_pos {
        if haystack.get(pos) == Some(&b'*') && haystack.get(pos.saturating_add(1)) == Some(&b'/') {
            return Some(pos);
        }
        pos = pos.saturating_add(1);
    }
    None
}

#[inline]
fn is_already_normalized(s: &str, plus_as_space: bool) -> bool {
    let bytes = s.as_bytes();
    let mut prev_space = false;
    let mut prev_slash = false;
    let mut prev_star = false;
    for &b in bytes {
        if b.is_ascii_uppercase()
            || b == b'%'
            || b == b'&'
            || (plus_as_space && b == b'+')
            || matches!(b, b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
        {
            return false;
        }
        if (prev_slash && b == b'*') || (prev_star && b == b'/') {
            return false;
        }
        if b == b' ' {
            if prev_space {
                return false;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        prev_slash = b == b'/';
        prev_star = b == b'*';
    }
    true
}

/// Decodes JSON string escapes (`\uXXXX` including UTF-16 surrogate pairs, `\/`, `\"`, `\\`,
/// `\t`, `\n`, `\r`) in linear $O(n)$ time (`NGN-SEC-044`), returning `Cow::Borrowed` when no
/// backslash is present.
#[must_use]
pub fn decode_json_escapes(input: &str) -> Cow<'_, str> {
    if !input.contains('\\') {
        return Cow::Borrowed(input);
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i: usize = 0;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\'
            && let Some(&esc) = bytes.get(i.saturating_add(1))
        {
            match esc {
                b'/' => {
                    out.push('/');
                    i = i.saturating_add(2);
                    continue;
                }
                b'"' => {
                    out.push('"');
                    i = i.saturating_add(2);
                    continue;
                }
                b'\\' => {
                    out.push('\\');
                    i = i.saturating_add(2);
                    continue;
                }
                b'n' => {
                    out.push('\n');
                    i = i.saturating_add(2);
                    continue;
                }
                b'r' => {
                    out.push('\r');
                    i = i.saturating_add(2);
                    continue;
                }
                b't' => {
                    out.push('\t');
                    i = i.saturating_add(2);
                    continue;
                }
                b'b' | b'f' => {
                    out.push(' ');
                    i = i.saturating_add(2);
                    continue;
                }
                b'u' | b'U' => {
                    if let Some(u1) = parse_hex4(bytes, i.saturating_add(2)) {
                        // Handle UTF-16 high/low surrogate pair `\uD800..=\uDBFF\uDC00..=\uDFFF`
                        if (0xD800..=0xDBFF).contains(&u1)
                            && bytes.get(i.saturating_add(6)) == Some(&b'\\')
                            && bytes
                                .get(i.saturating_add(7))
                                .is_some_and(|&c| c == b'u' || c == b'U')
                            && let Some(u2) = parse_hex4(bytes, i.saturating_add(8))
                            && (0xDC00..=0xDFFF).contains(&u2)
                        {
                            let high = u32::from(u1 - 0xD800);
                            let low = u32::from(u2 - 0xDC00);
                            let cp = 0x1_0000 + ((high << 10) | low);
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                                i = i.saturating_add(12);
                                continue;
                            }
                        }
                        if let Some(ch) = char::from_u32(u32::from(u1)) {
                            out.push(ch);
                            i = i.saturating_add(6);
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(rest) = input.get(i..)
            && let Some(ch) = rest.chars().next()
        {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
            continue;
        }
        i = i.saturating_add(1);
    }

    Cow::Owned(out)
}

#[inline]
fn parse_hex4(bytes: &[u8], start: usize) -> Option<u16> {
    let h0 = hex_val(*bytes.get(start)?)?;
    let h1 = hex_val(*bytes.get(start.saturating_add(1))?)?;
    let h2 = hex_val(*bytes.get(start.saturating_add(2))?)?;
    let h3 = hex_val(*bytes.get(start.saturating_add(3))?)?;
    Some((u16::from(h0) << 12) | (u16::from(h1) << 8) | (u16::from(h2) << 4) | u16::from(h3))
}

#[inline]
fn normalize_response_body(raw: &str) -> Cow<'_, str> {
    if !raw
        .bytes()
        .any(|b| b.is_ascii_uppercase() || matches!(b, b'\t' | b'\r' | b'\n' | 0x0b | 0x0c))
    {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n' | '\x0b' | '\x0c') {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            prev_space = false;
            if ch.is_ascii() {
                out.push(ch.to_ascii_lowercase());
            } else {
                for l in ch.to_lowercase() {
                    out.push(l);
                }
            }
        }
    }
    Cow::Owned(out)
}

fn url_decode_once(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b == b'%' || (plus_as_space && b == b'+'))
    {
        return Cow::Borrowed(input);
    }

    let mut raw_out = Vec::with_capacity(bytes.len());
    let mut i: usize = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if plus_as_space && b == b'+' {
            raw_out.push(b' ');
            i = i.saturating_add(1);
            continue;
        }
        if b == b'%' {
            // IIS `%u00XX` non-standard escape
            if bytes
                .get(i.saturating_add(1))
                .is_some_and(|&c| c == b'u' || c == b'U')
                && bytes.get(i.saturating_add(2)) == Some(&b'0')
                && bytes.get(i.saturating_add(3)) == Some(&b'0')
                && let (Some(&h1), Some(&h2)) = (
                    bytes.get(i.saturating_add(4)),
                    bytes.get(i.saturating_add(5)),
                )
                && let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2))
            {
                raw_out.push((v1 << 4) | v2);
                i = i.saturating_add(6);
                continue;
            }
            if let (Some(&h1), Some(&h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            ) && let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2))
            {
                raw_out.push((v1 << 4) | v2);
                i = i.saturating_add(3);
                continue;
            }
        }
        raw_out.push(b);
        i = i.saturating_add(1);
    }

    match String::from_utf8(raw_out) {
        Ok(s) => Cow::Owned(s),
        Err(err) => Cow::Owned(String::from_utf8_lossy(err.as_bytes()).into_owned()),
    }
}

fn decode_html_entities(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i: usize = 0;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'&' {
            // 1. HTML5 numeric entities `&#0000060[;]` or `&#x00003c[;]` (with arbitrary leading
            //    zeros up to 32 chars and optional trailing semicolon, `NGN-SEC-044`).
            if bytes.get(i.saturating_add(1)) == Some(&b'#')
                && let Some((decoded_ch, consumed_bytes)) =
                    parse_html5_numeric_entity(bytes, i.saturating_add(2))
            {
                out.push(decoded_ch);
                i = i.saturating_add(2).saturating_add(consumed_bytes);
                continue;
            }

            // 2. Named HTML entities `&lt;`, `&gt;`, `&quot;`, `&lpar;`, etc.
            if let Some(semi_rel) = find_byte_bounded(bytes, i.saturating_add(1), b';', 16) {
                let ent_start = i.saturating_add(1);
                let ent_end = ent_start.saturating_add(semi_rel);
                if let Some(entity) = input.get(ent_start..ent_end)
                    && let Some(decoded_ch) = resolve_named_html_entity(entity)
                {
                    out.push(decoded_ch);
                    i = ent_end.saturating_add(1);
                    continue;
                }
            }
        }
        if let Some(rest) = input.get(i..)
            && let Some(ch) = rest.chars().next()
        {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
            continue;
        }
        i = i.saturating_add(1);
    }
    out
}

fn parse_html5_numeric_entity(bytes: &[u8], start: usize) -> Option<(char, usize)> {
    let first = *bytes.get(start)?;
    let (is_hex, digit_start) = if first == b'x' || first == b'X' {
        (true, start.saturating_add(1))
    } else {
        (false, start)
    };

    let max_scan = 32_usize;
    let mut cursor = digit_start;
    let mut scanned = 0_usize;
    let mut acc: u32 = 0;
    let mut any_digit = false;

    while scanned < max_scan {
        let Some(&c) = bytes.get(cursor) else {
            break;
        };
        let digit = if is_hex {
            hex_val(c).map(u32::from)
        } else if c.is_ascii_digit() {
            Some(u32::from(c - b'0'))
        } else {
            None
        };
        let Some(d) = digit else {
            break;
        };
        any_digit = true;
        let radix: u32 = if is_hex { 16 } else { 10 };
        acc = acc.saturating_mul(radix).saturating_add(d);
        cursor = cursor.saturating_add(1);
        scanned = scanned.saturating_add(1);
    }

    if !any_digit {
        return None;
    }
    if bytes.get(cursor) == Some(&b';') {
        cursor = cursor.saturating_add(1);
    }
    let ch = char::from_u32(acc)?;
    Some((ch, cursor.saturating_sub(start)))
}

fn resolve_named_html_entity(entity: &str) -> Option<char> {
    if entity.eq_ignore_ascii_case("lt") {
        Some('<')
    } else if entity.eq_ignore_ascii_case("gt") {
        Some('>')
    } else if entity.eq_ignore_ascii_case("quot") {
        Some('"')
    } else if entity.eq_ignore_ascii_case("apos") {
        Some('\'')
    } else if entity.eq_ignore_ascii_case("amp") {
        Some('&')
    } else if entity.eq_ignore_ascii_case("colon") {
        Some(':')
    } else if entity.eq_ignore_ascii_case("tab") || entity.eq_ignore_ascii_case("newline") {
        Some(' ')
    } else if entity.eq_ignore_ascii_case("lpar") {
        Some('(')
    } else if entity.eq_ignore_ascii_case("rpar") {
        Some(')')
    } else if entity.eq_ignore_ascii_case("sol") {
        Some('/')
    } else if entity.eq_ignore_ascii_case("bsol") {
        Some('\\')
    } else if entity.eq_ignore_ascii_case("semi") {
        Some(';')
    } else if entity.eq_ignore_ascii_case("equals") {
        Some('=')
    } else if entity.eq_ignore_ascii_case("grave") {
        Some('`')
    } else if entity.eq_ignore_ascii_case("lcub") {
        Some('{')
    } else if entity.eq_ignore_ascii_case("rcub") {
        Some('}')
    } else if entity.eq_ignore_ascii_case("dollar") {
        Some('$')
    } else {
        None
    }
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn find_byte_bounded(haystack: &[u8], start: usize, needle: u8, max_scan: usize) -> Option<usize> {
    let slice = haystack.get(start..)?;
    let limit = slice.len().min(max_scan);
    let mut offset = 0;
    while offset < limit {
        if slice.get(offset) == Some(&needle) {
            return Some(offset);
        }
        offset = offset.saturating_add(1);
    }
    None
}

#[inline]
fn may_contain_block_comment_open(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (bytes.contains(&b'*') && raw.contains("/*"))
        || (bytes.contains(&b'%')
            && (contains_ascii_case_insensitive_bytes(bytes, b"%2f%2a")
                || contains_ascii_case_insensitive_bytes(bytes, b"%252f")))
}

#[inline]
fn contains_null_byte_or_encoded(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == 0 {
            return true;
        }
        if b == b'%'
            && (bytes.get(i..i + 3) == Some(b"%00".as_slice())
                || bytes.get(i..i + 5) == Some(b"%2500".as_slice()))
        {
            return true;
        }
    }
    false
}

#[inline]
fn contains_ascii_case_insensitive_bytes(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    let max_pos = haystack.len().saturating_sub(needle_lower.len());
    let mut pos = 0;
    while pos <= max_pos {
        if let Some(window) = haystack.get(pos..pos.saturating_add(needle_lower.len()))
            && window.eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
        pos = pos.saturating_add(1);
    }
    false
}

#[inline]
fn has_disallowed_control_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f)
}

#[inline]
pub(crate) fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[')
        && let Some(end_bracket) = rest.find(']')
    {
        return rest.get(..end_bracket).unwrap_or(host);
    }
    let colon_count = host.bytes().filter(|&b| b == b':').count();
    if colon_count == 1
        && let Some((h, _port)) = host.split_once(':')
    {
        return h;
    }
    host
}

// ============================================================================
// MIME / Method Gate & Streaming Multi-Codec Bounded Decompressor
// ============================================================================

/// Action returned by [`inspect_body_gate`] instructing `NginoraProxy` how to configure Pingora's
/// native pre-upstream early body buffer (`NGN-SEC-009`, `NGN-SEC-043`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyGateDecision {
    /// Do not buffer body (zero-copy streaming fast path for bodyless `GET`/`HEAD` or raw binary
    /// media uploads).
    SkipZeroCopy,
    /// Enable Pingora early body buffering up to `buffer_limit` bytes and inspect plaintext body.
    InspectPlaintext {
        /// Maximum bytes to buffer pre-upstream (`<= 1 MiB`).
        buffer_limit: usize,
        /// `true` if `Content-Length` already exceeds `buffer_limit` under `InspectPrefix`.
        known_truncated: bool,
        /// Configured truncation vs `413` rejection policy for chunked / HTTP/2 streams.
        on_body_limit: OnBodyLimit,
    },
    /// Enable Pingora early body buffering and run bounded decompression (`<= 10:1` zip-bomb cap).
    InspectCompressed {
        /// Maximum bytes to buffer/decompress (`<= 1 MiB`).
        buffer_limit: usize,
        /// Maximum allowed decompressed-to-compressed ratio (`10`).
        max_decompression_ratio: usize,
        /// `true` if `Content-Length` already exceeds `buffer_limit`.
        known_truncated: bool,
        /// Configured truncation vs `413` rejection policy for chunked / HTTP/2 streams.
        on_body_limit: OnBodyLimit,
    },
    /// Reject immediately with `413 Content Too Large` (`on_body_limit reject_413;`).
    RejectPayloadTooLarge413,
    /// Reject immediately with `415 Unsupported Media Type` (`allow_compressed_request_body off;`
    /// or unsupported/stacked `Content-Encoding`).
    RejectUnsupportedMediaType415,
}

/// Evaluates whether pre-upstream request body buffering should be activated (`NGN-SEC-009`,
/// `NGN-SEC-043`), assuming `Transfer-Encoding` is absent unless `content_length` is `None` on
/// body-carrying methods (`POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`).
#[must_use]
pub fn inspect_body_gate(
    waf_cfg: &WafConfig,
    method: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    content_length: Option<u64>,
) -> BodyGateDecision {
    inspect_body_gate_with_te(
        waf_cfg,
        method,
        content_type,
        content_encoding,
        content_length,
        false,
    )
}

/// Evaluates whether pre-upstream request body buffering should be activated, with explicit
/// `has_transfer_encoding` visibility so chunked `GET`/`HEAD`/`TRACE` smuggling bodies are caught
/// while normal bodyless `GET`/`HEAD`/`TRACE` requests bypass zero-copy (`NGN-SEC-009`).
#[must_use]
pub fn inspect_body_gate_with_te(
    waf_cfg: &WafConfig,
    method: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    content_length: Option<u64>,
    has_transfer_encoding: bool,
) -> BodyGateDecision {
    if waf_cfg.mode == WafMode::Off {
        return BodyGateDecision::SkipZeroCopy;
    }

    let limit = waf_cfg
        .inspect_body_limit
        .as_usize()
        .min(MAX_INSPECT_BODY_LIMIT_BYTES);
    if limit == 0 {
        return BodyGateDecision::SkipZeroCopy;
    }

    if content_length == Some(0) && !has_transfer_encoding {
        return BodyGateDecision::SkipZeroCopy;
    }

    // Skip `GET`, `HEAD`, and `TRACE` ONLY when no body (`Content-Length > 0`) and no
    // `Transfer-Encoding` is signaled (`NGN-SEC-009`).
    if is_strictly_bodyless_method(method)
        && content_length.is_none_or(|cl| cl == 0)
        && !has_transfer_encoding
    {
        return BodyGateDecision::SkipZeroCopy;
    }

    if !is_inspectable_mime(content_type, &waf_cfg.ruleset) {
        return BodyGateDecision::SkipZeroCopy;
    }

    let on_body_limit = waf_cfg.on_body_limit;
    let known_truncated = content_length.is_some_and(|cl| cl > limit as u64);
    if known_truncated && on_body_limit == OnBodyLimit::Reject413 {
        return BodyGateDecision::RejectPayloadTooLarge413;
    }

    if let Some(enc) = content_encoding.map(str::trim).filter(|s| !s.is_empty())
        && !enc.eq_ignore_ascii_case("identity")
    {
        if !waf_cfg.allow_compressed_request_body || !is_supported_content_encoding(enc) {
            return BodyGateDecision::RejectUnsupportedMediaType415;
        }
        return BodyGateDecision::InspectCompressed {
            buffer_limit: limit,
            max_decompression_ratio: MAX_DECOMPRESSION_RATIO,
            known_truncated,
            on_body_limit,
        };
    }

    BodyGateDecision::InspectPlaintext {
        buffer_limit: limit,
        known_truncated,
        on_body_limit,
    }
}

/// Returns `true` if `enc` is a single supported `Content-Encoding` codec (`gzip`, `x-gzip`,
/// `deflate`, `br`, `zstd`, or `identity`). Stacked encodings (`"gzip, br"`) return `false`.
#[must_use]
pub fn is_supported_content_encoding(enc: &str) -> bool {
    let trimmed = enc.trim();
    trimmed.eq_ignore_ascii_case("identity")
        || trimmed.eq_ignore_ascii_case("gzip")
        || trimmed.eq_ignore_ascii_case("x-gzip")
        || trimmed.eq_ignore_ascii_case("deflate")
        || trimmed.eq_ignore_ascii_case("br")
        || trimmed.eq_ignore_ascii_case("zstd")
}

/// Unified streaming multi-codec bounded decompressor (`gzip`, `deflate`, `br`, `zstd`) using
/// `Read::take` to enforce BOTH `<= 10:1` zip-bomb ratio (`Err(400)`) and `inspect_body_limit`
/// (`Err(413)` under `Reject413` or prefix truncation under `InspectPrefix`) BEFORE allocating
/// unbounded memory (`NGN-SEC-009`, `NGN-SEC-043`).
pub fn decompress_bounded(
    compressed: &[u8],
    content_encoding: &str,
    inspect_body_limit: usize,
    on_body_limit: OnBodyLimit,
) -> Result<(Vec<u8>, bool), u16> {
    decompress_bounded_stream(
        compressed,
        content_encoding,
        inspect_body_limit,
        on_body_limit,
        false,
    )
}

/// Streaming multi-codec bounded decompressor accepting `input_was_truncated` so truncated
/// `InspectPrefix` compressed streams (`> 64 KiB` compressed upload) inspect their decoded prefix
/// cleanly without spurious `UnexpectedEof` `400` errors (`NGN-SEC-009`).
pub fn decompress_bounded_stream(
    compressed: &[u8],
    content_encoding: &str,
    inspect_body_limit: usize,
    on_body_limit: OnBodyLimit,
    input_was_truncated: bool,
) -> Result<(Vec<u8>, bool), u16> {
    let enc = content_encoding.trim();
    if enc.is_empty() || enc.eq_ignore_ascii_case("identity") {
        let (slice, trunc) = validate_decompressed_body(
            compressed.len(),
            compressed,
            inspect_body_limit,
            on_body_limit,
        )?;
        return Ok((slice.to_vec(), trunc || input_was_truncated));
    }

    if compressed.is_empty() {
        return Ok((Vec::new(), input_was_truncated));
    }

    let limit = inspect_body_limit.min(MAX_INSPECT_BODY_LIMIT_BYTES);
    let ratio_cap = compressed
        .len()
        .max(1)
        .saturating_mul(MAX_DECOMPRESSION_RATIO);

    if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip") {
        let decoder = MultiGzDecoder::new(compressed);
        read_bounded_decoder(
            decoder,
            limit,
            ratio_cap,
            on_body_limit,
            input_was_truncated,
        )
    } else if enc.eq_ignore_ascii_case("deflate") {
        // RFC 9110 `deflate` is zlib-wrapped (RFC 1950), though legacy clients occasionally send
        // raw deflate (RFC 1951): try zlib first and fall back to raw deflate on header error.
        let zlib_res = read_bounded_decoder(
            ZlibDecoder::new(compressed),
            limit,
            ratio_cap,
            on_body_limit,
            input_was_truncated,
        );
        match zlib_res {
            Ok(ok) => Ok(ok),
            Err(400) if !is_zlib_header(compressed) => read_bounded_decoder(
                DeflateDecoder::new(compressed),
                limit,
                ratio_cap,
                on_body_limit,
                input_was_truncated,
            ),
            Err(code) => Err(code),
        }
    } else if enc.eq_ignore_ascii_case("br") {
        let decoder = brotli::Decompressor::new(compressed, 4096);
        read_bounded_decoder(
            decoder,
            limit,
            ratio_cap,
            on_body_limit,
            input_was_truncated,
        )
    } else if enc.eq_ignore_ascii_case("zstd") {
        let mut decoder = zstd::stream::read::Decoder::new(compressed).map_err(|_| 400_u16)?;
        decoder
            .window_log_max(MAX_ZSTD_WINDOW_LOG)
            .map_err(|_| 400_u16)?;
        read_bounded_decoder(
            decoder,
            limit,
            ratio_cap,
            on_body_limit,
            input_was_truncated,
        )
    } else {
        Err(415)
    }
}

fn read_bounded_decoder<R: Read>(
    reader: R,
    limit: usize,
    ratio_cap: usize,
    on_body_limit: OnBodyLimit,
    input_was_truncated: bool,
) -> Result<(Vec<u8>, bool), u16> {
    // We never need to read more than `min(ratio_cap, limit) + 1` bytes before deciding whether
    // we hit the 10:1 zip-bomb ceiling (`400`), the `Reject413` ceiling (`413`), or the
    // `InspectPrefix` truncation boundary!
    // Note: if `limit < ratio_cap` under `InspectPrefix`, we still check up to
    // `ratio_cap.min(limit.saturating_mul(2)).saturating_add(1)`? Wait: if `compressed` is 100
    // bytes (`ratio_cap = 1000`) and `limit = 65536`, `min(ratio_cap, limit) = 1000`, so reading
    // byte 1001 immediately trips `total_decoded > ratio_cap` (`400`)!
    // What if `compressed` is 10,000 bytes (`ratio_cap = 100,000`) and `limit = 65,536` under
    // `InspectPrefix`? At 65,536 bytes, expansion is only `6.5:1 <= 10:1`, so stopping at
    // `limit + 1` caps allocation at `64 KiB` AND enforces `<= 10:1` on all decoded bytes!
    let hard_take = ratio_cap.min(limit).saturating_add(1);
    let mut bounded = reader.take(hard_take as u64);

    let initial_cap = compressed_alloc_hint(limit, ratio_cap);
    let mut out = Vec::with_capacity(initial_cap);
    let mut chunk = [0_u8; 4096];
    let mut truncated = input_was_truncated;

    loop {
        match bounded.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let slice = chunk.get(..n).unwrap_or(&chunk);
                let next_len = out.len().saturating_add(slice.len());

                if next_len > ratio_cap {
                    return Err(400);
                }
                if next_len > limit {
                    return match on_body_limit {
                        OnBodyLimit::Reject413 => Err(413),
                        OnBodyLimit::InspectPrefix => {
                            let keep = limit.saturating_sub(out.len());
                            if let Some(prefix) = slice.get(..keep) {
                                out.extend_from_slice(prefix);
                            }
                            Ok((out, true))
                        }
                    };
                }
                out.extend_from_slice(slice);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                if input_was_truncated
                    && matches!(
                        err.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::InvalidInput
                            | io::ErrorKind::Other
                    )
                    && !out.is_empty()
                {
                    truncated = true;
                    break;
                }
                return Err(400);
            }
        }
    }

    Ok((out, truncated))
}

#[inline]
fn compressed_alloc_hint(limit: usize, ratio_cap: usize) -> usize {
    limit.min(ratio_cap).min(16 * 1024)
}

#[inline]
fn is_zlib_header(bytes: &[u8]) -> bool {
    let (Some(&cmf), Some(&flg)) = (bytes.first(), bytes.get(1)) else {
        return false;
    };
    (cmf & 0x0f) == 8 && ((u16::from(cmf) << 8 | u16::from(flg)) % 31 == 0)
}

/// Validates an already-decompressed request body buffer against zip-bomb expansion (`<= 10:1`)
/// and `inspect_body_limit` truncation policy.
pub fn validate_decompressed_body(
    compressed_len: usize,
    decompressed: &[u8],
    inspect_body_limit: usize,
    on_body_limit: OnBodyLimit,
) -> Result<(&[u8], bool), u16> {
    let max_allowed_ratio_bytes = compressed_len
        .max(1)
        .saturating_mul(MAX_DECOMPRESSION_RATIO);
    if decompressed.len() > max_allowed_ratio_bytes {
        return Err(400);
    }

    let limit = inspect_body_limit.min(MAX_INSPECT_BODY_LIMIT_BYTES);
    if decompressed.len() > limit {
        return match on_body_limit {
            OnBodyLimit::Reject413 => Err(413),
            OnBodyLimit::InspectPrefix => {
                let prefix = decompressed.get(..limit).unwrap_or(decompressed);
                Ok((prefix, true))
            }
        };
    }

    Ok((decompressed, false))
}

#[inline]
fn is_strictly_bodyless_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("TRACE")
}

#[inline]
fn is_inspectable_mime(content_type: Option<&str>, ruleset: &WafRuleset) -> bool {
    let is_strict = matches!(ruleset, WafRuleset::CrsStrict);
    let Some(raw_ct) = content_type else {
        return true;
    };

    let base_mime = raw_ct.split(';').next().unwrap_or(raw_ct).trim();
    if base_mime.is_empty() {
        return true;
    }

    // Explicit pure-binary media / RPC payloads skipped for zero-copy streaming
    if base_mime.eq_ignore_ascii_case("application/octet-stream")
        || starts_with_ignore_ascii_case(base_mime, "image/")
        || starts_with_ignore_ascii_case(base_mime, "video/")
        || starts_with_ignore_ascii_case(base_mime, "audio/")
        || starts_with_ignore_ascii_case(base_mime, "font/")
        || starts_with_ignore_ascii_case(base_mime, "application/grpc")
        || base_mime.eq_ignore_ascii_case("application/protobuf")
        || base_mime.eq_ignore_ascii_case("application/pdf")
        || base_mime.eq_ignore_ascii_case("application/zip")
        || base_mime.eq_ignore_ascii_case("application/gzip")
        || base_mime.eq_ignore_ascii_case("application/x-tar")
        || base_mime.eq_ignore_ascii_case("application/wasm")
    {
        return false;
    }

    // Text, JSON, Form-URL-Encoded, Multipart Form-Data (`NGN-SEC-009`), XML, GraphQL, JS
    if starts_with_ignore_ascii_case(base_mime, "text/")
        || starts_with_ignore_ascii_case(base_mime, "multipart/form-data")
        || base_mime.eq_ignore_ascii_case("application/json")
        || ends_with_ignore_ascii_case(base_mime, "+json")
        || base_mime.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || base_mime.eq_ignore_ascii_case("application/xml")
        || ends_with_ignore_ascii_case(base_mime, "+xml")
        || base_mime.eq_ignore_ascii_case("application/graphql")
        || base_mime.eq_ignore_ascii_case("application/javascript")
    {
        return true;
    }

    // Under `crs_strict`, inspect unrecognized/custom non-binary MIME types (`NGN-SEC-009`).
    is_strict
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    let start = s.len().checked_sub(suffix.len());
    start
        .and_then(|idx| s.as_bytes().get(idx..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

// ============================================================================
// Built-in OWASP CRS Rule Catalog (`913xxx` .. `942xxx`, Paranoia Levels 1–4)
// ============================================================================

fn builtin_crs_specs() -> Vec<CustomRuleSpec> {
    vec![
        // --------------------------------------------------------------------
        // 913xxx: Automated Scanner & Known Exploit Path Detection
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 913_100,
            category: RuleCategory::Scanner,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::USER_AGENT.union(RuleTargets::HEADERS),
            description: "Found User-Agent associated with security scanner".to_owned(),
            anchors: str_vec(&[
                "sqlmap",
                "nikto",
                "acunetix",
                "nessus",
                "nuclei",
                "masscan",
                "zmeu",
                "dirbuster",
                "gobuster",
                "wfuzz",
                "havij",
                "nmap scripting",
            ]),
            pattern: r"(?i)\b(?:sqlmap|nikto|acunetix|nessus|nuclei|masscan|zmeu|dirbuster|gobuster|wfuzz|havij|nmap\s+scripting)\b".to_owned(),
        },
        CustomRuleSpec {
            id: 913_110,
            category: RuleCategory::Scanner,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::URI,
            description: "Sensitive dotfile, credential, or debug endpoint probe".to_owned(),
            anchors: str_vec(&[
                "/.env",
                "/.git/",
                "/wp-config.php",
                "/phpinfo.php",
                "/actuator/heapdump",
                "/.aws/credentials",
                "/.ssh/id_rsa",
            ]),
            pattern: r"(?i)(?:^|/)(?:\.env(?:\.|$)|\.git/(?:config|head)|wp-config\.php(?:\.bak|~|\.old)?|phpinfo\.php|actuator/heapdump|\.aws/credentials|\.ssh/id_rsa)".to_owned(),
        },
        CustomRuleSpec {
            id: 913_120,
            category: RuleCategory::Scanner,
            severity: CrsSeverity::Warning,
            paranoia_level: 2,
            targets: RuleTargets::HEADERS.union(RuleTargets::URI),
            description: "Scanner probe header name/value or CGI exploit path".to_owned(),
            anchors: str_vec(&[
                "acunetix-product",
                "acunetix-scanning",
                "x-scanner",
                "x-wipmania",
                "/cgi-bin/test-cgi",
                "/phpmyadmin/scripts/setup.php",
            ]),
            pattern: r"(?i)(?:acunetix-(?:product|scanning)|x-scanner|x-wipmania|/cgi-bin/test-cgi|/phpmyadmin/scripts/setup\.php)".to_owned(),
        },
        // --------------------------------------------------------------------
        // 930xxx: Local File Inclusion (LFI) & Path Traversal
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 930_100,
            category: RuleCategory::Lfi,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "Path Traversal Attack (/../ or \\..\\)".to_owned(),
            anchors: str_vec(&["../", "..\\", "/.."]),
            pattern: r"(?:(?:\.\./|\.\.\\)+|(?:^|[/\\])\.\.(?:[/\\]|$))".to_owned(),
        },
        CustomRuleSpec {
            id: 930_120,
            category: RuleCategory::Lfi,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "OS File Access Attempt (/etc/passwd, /proc/self, win.ini)".to_owned(),
            anchors: str_vec(&[
                "/etc/passwd",
                "/etc/shadow",
                "/etc/hosts",
                "/proc/self/",
                "win.ini",
                "boot.ini",
                "windows\\system32",
                "windows/system32",
            ]),
            pattern: r"(?i)(?:/etc/(?:passwd|shadow|group|hosts)|/proc/self/(?:environ|cmdline|maps)|(?:\b|[/\\])(?:win|boot)\.ini|windows[/\\]system32)".to_owned(),
        },
        CustomRuleSpec {
            id: 930_130,
            category: RuleCategory::Lfi,
            severity: CrsSeverity::Critical,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "Restricted File/PHP Stream Wrapper LFI Attempt".to_owned(),
            anchors: str_vec(&["php://", "file://", "expect://", "phar://", "zip://"]),
            pattern: r"(?i)\b(?:php://(?:filter|input|fd|memory)|file:///|expect://|phar://|zip://)".to_owned(),
        },
        CustomRuleSpec {
            id: 931_130,
            category: RuleCategory::Lfi,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "Cloud Instance Metadata SSRF URL Attempt".to_owned(),
            anchors: str_vec(&[
                "169.254.169.254",
                "169.254.170.2",
                "metadata.google.internal",
                "fd00:ec2::254",
            ]),
            pattern: r"(?i)(?:169\.254\.(?:169\.254|170\.2)|metadata\.google\.internal|fd00:ec2::254)".to_owned(),
        },
        // --------------------------------------------------------------------
        // 932xxx: Remote Command Execution (RCE) / Shell & JNDI Injection
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 932_100,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "Remote Command Execution: Unix/Windows shell command injection".to_owned(),
            anchors: str_vec(&[
                "/bin/sh",
                "/bin/bash",
                "cmd.exe",
                "powershell",
                "$(",
                ";cat ",
                "; cat ",
                "|cat ",
                "| cat ",
                "|id",
                "| id",
                ";id",
                "; id",
                "|uname",
                "| uname",
                ";uname",
                "; uname",
                "&&whoami",
                "&& whoami",
                "&&id",
                "&& id",
                "&&uname",
                "&& uname",
                "|whoami",
                "| whoami",
                ";whoami",
                "; whoami",
                "curl http",
                "wget http",
            ]),
            pattern: r"(?i)(?:/bin/(?:ba|da|z|k)?sh\b|cmd\.exe\s*/c|powershell(?:\.exe)?\s+-(?:enc|e|command)\b|\$\(\s*(?:id|whoami|uname|cat|curl|wget|nc|bash|sh)\b|[;|&\n]\s*(?:id|whoami|uname|cat\s+/|curl\s+https?://|wget\s+https?://))".to_owned(),
        },
        CustomRuleSpec {
            id: 932_130,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "Remote Command Execution: Log4Shell / JNDI / EL expression injection".to_owned(),
            anchors: str_vec(&["${jndi:", "${lower:", "${upper:", "${env:", "${sys:"]),
            pattern: r"(?i)\$\{(?:jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|corba|nds|http)|(?:lower|upper|env|sys)\s*:)".to_owned(),
        },
        CustomRuleSpec {
            id: 932_160,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Critical,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "Server-Side Template Injection (SSTI) Attempt".to_owned(),
            anchors: str_vec(&["{{", "<%=", "${"]),
            pattern: r"(?i)(?:\{\{\s*(?:\d+\s*[*+\-/]\s*\d+|[^}]{0,64}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|config\.items|self\.__init__|cycler|joiner|lipsum|request\.application))|<%\s*=|\$\{\s*\d+\s*[*+\-/]\s*\d+\s*\})".to_owned(),
        },
        CustomRuleSpec {
            id: 932_150,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Error,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "Remote Command Execution: Direct shell reverse-shell / IFS constructs".to_owned(),
            anchors: str_vec(&["/dev/tcp/", "$ifs", "${ifs}", "mkfifo ", "nc -e "]),
            pattern: r"(?i)(?:/dev/(?:tcp|udp)/[a-z0-9._-]+/\d+|\$\{?ifs\}?|\bmkfifo\s+\S+|\bnc\s+-e\s+/bin/)".to_owned(),
        },
        CustomRuleSpec {
            id: 932_200,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Warning,
            paranoia_level: 3,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Strict Paranoia Level 3 shell metacharacter / backtick execution".to_owned(),
            anchors: str_vec(&["`", "$(", "&&", "||"]),
            pattern: r"(?:`[^`]+`|\$\([^)]+\)|(?:&&|\|\|)\s*[a-z_][a-z0-9_./-]*)".to_owned(),
        },
        // --------------------------------------------------------------------
        // 941xxx: Cross-Site Scripting (XSS)
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 941_100,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "XSS Attack Detected: <script> tag injection".to_owned(),
            anchors: str_vec(&["<script", "</script"]),
            pattern: r"(?i)</?script\b[^>]*>".to_owned(),
        },
        CustomRuleSpec {
            id: 941_110,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "XSS Attack Detected: javascript:/vbscript:/data:text/html URI".to_owned(),
            anchors: str_vec(&["javascript:", "vbscript:", "data:text/html"]),
            pattern: r"(?i)(?:\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html\b)".to_owned(),
        },
        CustomRuleSpec {
            id: 941_160,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "XSS Attack Detected: HTML inline event handler attribute".to_owned(),
            anchors: str_vec(&[
                "onerror",
                "onload",
                "onclick",
                "onmouseover",
                "onfocus",
                "ontoggle",
                "onanimationstart",
                "onsubmit",
            ]),
            pattern: r"(?i)(?:<[^>]*\s|\b)on(?:error|load|click|mouseover|mouseenter|focus|blur|toggle|animationstart|submit)\s*=".to_owned(),
        },
        CustomRuleSpec {
            id: 941_180,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Critical,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "XSS Attack Detected: DOM sink or embedded active HTML container".to_owned(),
            anchors: str_vec(&[
                "<svg",
                "<iframe",
                "<object",
                "<embed",
                "document.cookie",
                "document.domain",
                "string.fromcharcode",
            ]),
            pattern: r"(?i)(?:<(?:svg|iframe|object|embed)\b[^>]*>|\bdocument\.(?:cookie|domain)\b|\bstring\.fromcharcode\s*\()".to_owned(),
        },
        CustomRuleSpec {
            id: 941_320,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Warning,
            paranoia_level: 3,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Strict Paranoia Level 3 HTML tag injection in parameters".to_owned(),
            anchors: str_vec(&["<img", "<body", "<style", "<meta", "<base", "<form"]),
            pattern: r"(?i)<(?:img|body|style|meta|base|form)\b[^>]*>".to_owned(),
        },
        // --------------------------------------------------------------------
        // 942xxx: SQL Injection (SQLi)
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 942_100,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: UNION SELECT query".to_owned(),
            anchors: str_vec(&["union"]),
            pattern: r"(?i)\bunion[\s(]+(?:all[\s(]+|distinct[\s(]+)?select\b".to_owned(),
        },
        CustomRuleSpec {
            id: 942_110,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: Spaced & spaceless boolean tautology / auth bypass".to_owned(),
            anchors: str_vec(&[
                "' or ",
                "\" or ",
                "'or'",
                "\"or\"",
                "'or(",
                "\"or(",
                "')or(",
                "\")or(",
                "'or ",
                "\"or ",
                " or 1=1",
                " or '1'='1",
                "'||",
                "\"||",
                "'--",
                "\"--",
                "'#",
            ]),
            pattern: r#"(?i)(?:['")]\s*or\s*(?:['"(]|\btrue\b|\d+\s*=)|['"]\s*or\s+(?:['"]?[a-z0-9_]+['"]?\s*=\s*['"]?[a-z0-9_]+|\btrue\b)|['"]\s*\|\|\s*(?:['"(0-9]|\btrue\b)|\bor\s+1\s*=\s*1\b|(?:admin|root)['"]\s*(?:--|#))"#.to_owned(),
        },
        CustomRuleSpec {
            id: 942_160,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: Blind time-delay, schema enumeration, or file I/O".to_owned(),
            anchors: str_vec(&[
                "sleep(",
                "pg_sleep(",
                "benchmark(",
                "waitfor delay",
                "information_schema",
                "into outfile",
                "into dumpfile",
                "load_file(",
                "xp_cmdshell",
            ]),
            pattern: r"(?i)(?:\b(?:pg_sleep|sleep|benchmark|load_file)\s*\(|\bwaitfor\s+delay\s+['\x22]|\binformation_schema\b|\binto\s+(?:out|dump)file\b|\bxp_cmdshell\b)".to_owned(),
        },
        CustomRuleSpec {
            id: 942_170,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: Hex literal combined with SQL keywords".to_owned(),
            anchors: str_vec(&["0x"]),
            pattern: r"(?i)(?:\b0x[0-9a-f]{6,}\b[^&\r\n]{0,32}\b(?:select|union|from|where|having|group\s+by)\b|\b(?:select|union)\b[^&\r\n]{0,32}\b0x[0-9a-f]{6,}\b)".to_owned(),
        },
        CustomRuleSpec {
            id: 942_200,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: Stacked DDL/DML queries or XML error extraction".to_owned(),
            anchors: str_vec(&[
                "drop table",
                "delete from",
                "insert into",
                "extractvalue(",
                "updatexml(",
            ]),
            pattern: r"(?i)(?:;\s*(?:drop\s+table|delete\s+from|insert\s+into|alter\s+table)\b|\b(?:extractvalue|updatexml)\s*\()".to_owned(),
        },
        CustomRuleSpec {
            id: 942_430,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Warning,
            paranoia_level: 3,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Strict Paranoia Level 3 SQL comment/char probing".to_owned(),
            anchors: str_vec(&["-- ", "'#", "char(", "chr(", "concat("]),
            pattern: r"(?i)(?:['\x22]\s*(?:--\s|#)|\b(?:char|chr|concat)\s*\(\s*\d+)".to_owned(),
        },
        CustomRuleSpec {
            id: 942_460,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Notice,
            paranoia_level: 4,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Paranoia Level 4 aggressive SQL quote/operator heuristic".to_owned(),
            anchors: str_vec(&["select ", "having ", "group by "]),
            pattern: r"(?i)\b(?:select\s+\S+\s+from\b|having\s+\d+\s*=|group\s+by\s+\d+)".to_owned(),
        },
        // --------------------------------------------------------------------
        // 950xxx: Outbound Response Data Leakage Inspection
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 950_100,
            category: RuleCategory::DataLeak,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::RESPONSE_BODY,
            description: "Outbound SQL error message data leakage".to_owned(),
            anchors: str_vec(&[
                "you have an error in your sql syntax",
                "sqlstate[",
                "pg_query(",
                "mysql_fetch_",
                "sqlite3::",
                "ora-",
                "unclosed quotation mark after the character string",
                "odbc sql server driver",
                "microsoft ole db provider for",
                "psycopg2.",
                "syntax error at or near",
            ]),
            pattern: r"(?i)(?:you have an error in your sql syntax|sqlstate\[[0-9a-z]{5}\]|pg_query\(|mysql_fetch_(?:array|assoc|row)|sqlite3::|ora-\d{5}:|unclosed quotation mark after the character string|odbc sql server driver|microsoft ole db provider for (?:sql server|odbc)|psycopg2\.(?:errors|programmingerror|operationalerror)|syntax error at or near)".to_owned(),
        },
        CustomRuleSpec {
            id: 950_200,
            category: RuleCategory::DataLeak,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::RESPONSE_BODY,
            description: "Outbound application stack trace or PHP fatal error leakage".to_owned(),
            anchors: str_vec(&[
                "fatal error:",
                "parse error:",
                "traceback (most recent call last)",
                "stack trace:",
                "caused by:",
                "at java.",
                "at org.springframework.",
                "system.nullreferenceexception",
                " on line ",
            ]),
            pattern: r"(?i)(?:\bfatal error:\s+uncaught\b|\bparse error:\s+syntax error\b|\b(?:warning|fatal error|notice):[^\r\n]{0,160}\.php on line \d+|\btraceback \(most recent call last\):|\b(?:stack trace:|caused by:)\s*[a-z0-9_.$]+|\bat (?:java\.|javax\.|org\.springframework\.|sun\.)[a-z0-9_.$]+\([^)]+\.java:\d+\)|\bsystem\.(?:nullreference|invalidoperation|argument)exception\b)".to_owned(),
        },
        CustomRuleSpec {
            id: 950_300,
            category: RuleCategory::DataLeak,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::RESPONSE_BODY,
            description: "Outbound PEM private key material leakage".to_owned(),
            anchors: str_vec(&[
                "-----begin rsa private key-----",
                "-----begin ec private key-----",
                "-----begin dsa private key-----",
                "-----begin openssh private key-----",
                "-----begin private key-----",
                "-----begin encrypted private key-----",
                "-----begin pgp private key block-----",
            ]),
            pattern: r"(?i)-----begin\s+(?:rsa|ec|dsa|openssh|pgp|encrypted)?\s*private\s+key(?:\s+block)?-----".to_owned(),
        },
    ]
}

fn str_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|&s| s.to_owned()).collect()
}

// ============================================================================
// Custom Ruleset Loader (YAML, JSON, and ModSecurity `SecRule`)
// ============================================================================

/// Supported external custom ruleset file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomRulesetFormat {
    /// Detect format automatically from file extension or content.
    Auto,
    /// YAML ruleset (`rules: [...]` or top-level sequence).
    Yaml,
    /// JSON ruleset (`{"rules": [...]}` or top-level array).
    Json,
    /// ModSecurity `SecRule VARIABLES "@rx PATTERN" "id:N,phase:1|2,deny|log,status:403,score:N"`.
    ModSecurity,
}

/// Parsed custom ruleset payload returned by [`parse_custom_ruleset`] and [`load_custom_ruleset_file`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoadedCustomRuleset {
    /// Optional ruleset-level paranoia level (`1..=4`).
    pub paranoia_level: Option<u8>,
    /// Compiled custom rule specifications.
    pub rules: Vec<CustomRuleSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RulesetDoc {
    List(Vec<YamlOrJsonRule>),
    Object {
        #[serde(default)]
        paranoia_level: Option<u8>,
        rules: Vec<YamlOrJsonRule>,
    },
}

#[derive(Debug, Deserialize)]
struct YamlOrJsonRule {
    id: u32,
    #[serde(default)]
    category: Option<RuleCategory>,
    #[serde(default)]
    severity: Option<CrsSeverity>,
    #[serde(default)]
    score: Option<u32>,
    #[serde(default)]
    paranoia_level: Option<u8>,
    #[serde(default)]
    targets: Option<YamlTargets>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    anchors: Vec<String>,
    pattern: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum YamlTargets {
    Mask(u8),
    Single(String),
    List(Vec<String>),
}

/// Loads and parses an external YAML, JSON, or ModSecurity `SecRule` custom ruleset file.
pub fn load_custom_ruleset_file(path: &Path) -> Result<LoadedCustomRuleset, WafError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|e| {
        WafError::Compilation(format!(
            "failed to read custom WAF ruleset '{}': {e}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        WafError::Compilation(format!(
            "failed to inspect custom WAF ruleset '{}': {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(WafError::Compilation(format!(
            "custom WAF ruleset '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_CUSTOM_RULESET_BYTES as u64 {
        return Err(WafError::Compilation(format!(
            "custom WAF ruleset '{}' exceeds maximum size of {} bytes",
            path.display(),
            MAX_CUSTOM_RULESET_BYTES
        )));
    }

    let mut content = String::new();
    let read_cap = (MAX_CUSTOM_RULESET_BYTES as u64).saturating_add(1);
    file.take(read_cap)
        .read_to_string(&mut content)
        .map_err(|e| {
            WafError::Compilation(format!(
                "failed to read custom WAF ruleset '{}': {e}",
                path.display()
            ))
        })?;
    if content.len() > MAX_CUSTOM_RULESET_BYTES {
        return Err(WafError::Compilation(format!(
            "custom WAF ruleset '{}' exceeds maximum size of {} bytes",
            path.display(),
            MAX_CUSTOM_RULESET_BYTES
        )));
    }

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    let format = match ext.as_deref() {
        Some("json") => CustomRulesetFormat::Json,
        Some("yaml" | "yml") => CustomRulesetFormat::Yaml,
        Some("conf" | "rules" | "secrules" | "modsec") => CustomRulesetFormat::ModSecurity,
        _ => CustomRulesetFormat::Auto,
    };

    parse_custom_ruleset(&content, format)
}

/// Parses an external custom ruleset string in YAML, JSON, or ModSecurity `SecRule` syntax.
pub fn parse_custom_ruleset(
    content: &str,
    format: CustomRulesetFormat,
) -> Result<LoadedCustomRuleset, WafError> {
    if content.len() > MAX_CUSTOM_RULESET_BYTES {
        return Err(WafError::Compilation(format!(
            "custom WAF ruleset payload exceeds maximum size of {} bytes",
            MAX_CUSTOM_RULESET_BYTES
        )));
    }

    let resolved = match format {
        CustomRulesetFormat::Auto => detect_ruleset_format(content),
        other => other,
    };

    match resolved {
        CustomRulesetFormat::Json => {
            let doc: RulesetDoc = serde_json::from_str(content)
                .map_err(|e| WafError::Compilation(format!("invalid JSON WAF ruleset: {e}")))?;
            convert_ruleset_doc(doc)
        }
        CustomRulesetFormat::Yaml | CustomRulesetFormat::Auto => {
            validate_yaml_no_aliases(content)?;
            let doc: RulesetDoc = serde_yaml::from_str(content)
                .map_err(|e| WafError::Compilation(format!("invalid YAML WAF ruleset: {e}")))?;
            convert_ruleset_doc(doc)
        }
        CustomRulesetFormat::ModSecurity => {
            let rules = parse_modsec_secrules(content)?;
            Ok(LoadedCustomRuleset {
                paranoia_level: None,
                rules,
            })
        }
    }
}

fn validate_yaml_no_aliases(content: &str) -> Result<(), WafError> {
    let mut block_scalar_min_indent: Option<usize> = None;

    for line in content.lines() {
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim();
        if let Some(min_ind) = block_scalar_min_indent {
            if trimmed.is_empty() || indent >= min_ind {
                continue;
            }
            block_scalar_min_indent = None;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let bytes = line.as_bytes();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut expect_node_start = true;
        let mut saw_delim_for_block = false;
        let mut idx = 0_usize;

        while let Some(&b) = bytes.get(idx) {
            if in_single {
                if b == b'\'' {
                    if bytes.get(idx.saturating_add(1)) == Some(&b'\'') {
                        idx = idx.saturating_add(2);
                        continue;
                    }
                    in_single = false;
                }
                idx = idx.saturating_add(1);
                continue;
            }
            if in_double {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                }
                idx = idx.saturating_add(1);
                continue;
            }

            if b == b'\'' {
                in_single = true;
                expect_node_start = false;
                idx = idx.saturating_add(1);
                continue;
            }
            if b == b'"' {
                in_double = true;
                expect_node_start = false;
                idx = idx.saturating_add(1);
                continue;
            }
            if b == b'#'
                && (idx == 0
                    || bytes
                        .get(idx.saturating_sub(1))
                        .is_some_and(|&prev| matches!(prev, b' ' | b'\t')))
            {
                break;
            }

            if matches!(b, b' ' | b'\t') {
                idx = idx.saturating_add(1);
                continue;
            }

            if expect_node_start {
                if matches!(b, b'&' | b'*') {
                    let next = bytes.get(idx.saturating_add(1)).copied();
                    if !matches!(next, None | Some(b' ' | b'\t' | b',' | b']' | b'}' | b':')) {
                        return Err(WafError::Compilation(
                            "YAML anchors and aliases are prohibited in custom WAF rulesets"
                                .to_owned(),
                        ));
                    }
                }
                if bytes.get(idx..idx.saturating_add(2)) == Some(b"<<".as_slice()) {
                    let mut after = idx.saturating_add(2);
                    while matches!(bytes.get(after), Some(b' ' | b'\t')) {
                        after = after.saturating_add(1);
                    }
                    if bytes.get(after) == Some(&b':') {
                        return Err(WafError::Compilation(
                            "YAML merge keys are prohibited in custom WAF rulesets".to_owned(),
                        ));
                    }
                }
                if saw_delim_for_block && matches!(b, b'|' | b'>') {
                    let rest = line.get(idx.saturating_add(1)..).unwrap_or("").trim();
                    let rest_no_comment = rest.split('#').next().unwrap_or("").trim();
                    if rest_no_comment
                        .bytes()
                        .all(|c| matches!(c, b'+' | b'-' | b'0'..=b'9'))
                    {
                        block_scalar_min_indent = Some(indent.saturating_add(1));
                        break;
                    }
                }
            }

            let next_ws_or_eol = matches!(
                bytes.get(idx.saturating_add(1)).copied(),
                None | Some(b' ' | b'\t' | b'\r' | b'\n')
            );
            if matches!(b, b'[' | b'{' | b',') {
                expect_node_start = true;
                saw_delim_for_block = false;
            } else if matches!(b, b':' | b'-') && next_ws_or_eol {
                expect_node_start = true;
                saw_delim_for_block = true;
            } else {
                expect_node_start = false;
                saw_delim_for_block = false;
            }
            idx = idx.saturating_add(1);
        }
    }

    Ok(())
}

fn detect_ruleset_format(content: &str) -> CustomRulesetFormat {
    let trimmed = content.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return CustomRulesetFormat::Json;
    }
    for line in trimmed.lines() {
        let l = line.trim_start();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l.len() >= 7
            && l.get(..7)
                .is_some_and(|head| head.eq_ignore_ascii_case("secrule"))
        {
            return CustomRulesetFormat::ModSecurity;
        }
        break;
    }
    if trimmed.contains("SecRule ") || trimmed.contains("secrule ") {
        return CustomRulesetFormat::ModSecurity;
    }
    CustomRulesetFormat::Yaml
}

fn convert_ruleset_doc(doc: RulesetDoc) -> Result<LoadedCustomRuleset, WafError> {
    let (pl_opt, raw_rules) = match doc {
        RulesetDoc::List(rules) => (None, rules),
        RulesetDoc::Object {
            paranoia_level,
            rules,
        } => (paranoia_level.map(|p| p.clamp(1, 4)), rules),
    };

    let mut rules = Vec::with_capacity(raw_rules.len());
    for entry in raw_rules {
        let severity = match entry.severity {
            Some(sev) => sev,
            None => score_to_severity(entry.score.unwrap_or(5)),
        };
        let targets = match entry.targets {
            Some(YamlTargets::Mask(m)) => RuleTargets(m),
            Some(YamlTargets::Single(ref s)) => parse_target_name(s).unwrap_or(RuleTargets::ALL),
            Some(YamlTargets::List(ref items)) => {
                let mut mask = RuleTargets(0);
                for item in items {
                    if let Some(t) = parse_target_name(item) {
                        mask = mask.union(t);
                    }
                }
                if mask.0 == 0 { RuleTargets::ALL } else { mask }
            }
            None => RuleTargets::ALL,
        };
        let anchors = if entry.anchors.is_empty() {
            extract_regex_anchors(&entry.pattern)
        } else {
            entry.anchors
        };

        // Validate regex eagerly at parse time.
        Regex::new(&entry.pattern).map_err(|e| WafError::InvalidRule {
            rule_id: entry.id,
            reason: e.to_string(),
        })?;

        rules.push(CustomRuleSpec {
            id: entry.id,
            category: entry.category.unwrap_or(RuleCategory::Custom),
            severity,
            paranoia_level: entry.paranoia_level.unwrap_or(1).clamp(1, 4),
            targets,
            description: entry
                .description
                .unwrap_or_else(|| format!("Custom rule {}", entry.id)),
            anchors,
            pattern: entry.pattern,
        });
    }

    Ok(LoadedCustomRuleset {
        paranoia_level: pl_opt,
        rules,
    })
}

#[inline]
const fn score_to_severity(score: u32) -> CrsSeverity {
    if score >= 5 {
        CrsSeverity::Critical
    } else if score == 4 {
        CrsSeverity::Error
    } else if score == 3 {
        CrsSeverity::Warning
    } else {
        CrsSeverity::Notice
    }
}

fn parse_target_name(raw: &str) -> Option<RuleTargets> {
    let norm = raw.trim().to_ascii_uppercase();
    match norm.as_str() {
        "URI" | "REQUEST_URI" | "REQUEST_URI_RAW" => Some(RuleTargets::URI),
        "QUERY" | "QUERY_STRING" | "ARGS_GET" | "ARGS_GET_NAMES" => Some(RuleTargets::QUERY),
        "HEADERS" | "REQUEST_HEADERS" | "REQUEST_HEADERS_NAMES" => Some(RuleTargets::HEADERS),
        "USER_AGENT" | "REQUEST_HEADERS:USER-AGENT" => Some(RuleTargets::USER_AGENT),
        "COOKIES" | "REQUEST_COOKIES" | "REQUEST_COOKIES_NAMES" => Some(RuleTargets::COOKIES),
        "BODY" | "REQUEST_BODY" | "ARGS_POST" | "ARGS_POST_NAMES" | "XML" => {
            Some(RuleTargets::BODY)
        }
        "ARGS" | "ARGS_NAMES" => Some(RuleTargets::QUERY.union(RuleTargets::BODY)),
        "PARAMS" => Some(RuleTargets::PARAMS),
        "RESPONSE_BODY" => Some(RuleTargets::RESPONSE_BODY),
        "RESPONSE_HEADERS" => Some(RuleTargets::RESPONSE_HEADERS),
        "RESPONSE" => Some(RuleTargets::RESPONSE),
        "ALL" => Some(RuleTargets::ALL),
        _ => None,
    }
}

/// Parses ModSecurity `SecRule` directives of the form:
/// `SecRule VARIABLES "@rx PATTERN" "id:N,phase:1|2,deny|log,status:403,score:N"`
pub fn parse_modsec_secrules(content: &str) -> Result<Vec<CustomRuleSpec>, WafError> {
    let joined_lines = join_modsec_continuations(content);
    let mut rules = Vec::new();

    for raw_line in joined_lines {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = tokenize_modsec_line(line)?;
        let Some(directive) = tokens.first() else {
            continue;
        };
        if !directive.eq_ignore_ascii_case("SecRule") {
            // Allow benign companion directives like `SecRuleEngine` or `SecAction` without
            // failing rule compilation if present in exported ModSecurity files.
            if directive.eq_ignore_ascii_case("SecRuleEngine")
                || directive.eq_ignore_ascii_case("SecDefaultAction")
            {
                continue;
            }
            return Err(WafError::Compilation(format!(
                "unsupported ModSecurity directive '{directive}'"
            )));
        }

        let (Some(vars_tok), Some(op_tok)) = (tokens.get(1), tokens.get(2)) else {
            return Err(WafError::InvalidRule {
                rule_id: 0,
                reason: "SecRule requires VARIABLES and OPERATOR arguments".to_owned(),
            });
        };
        let actions_tok = tokens.get(3).map(String::as_str).unwrap_or("");

        let actions = parse_modsec_actions(actions_tok)?;
        let mut targets = parse_modsec_variables(vars_tok);
        if targets.0 == 0 {
            targets = match actions.phase {
                Some(3) => RuleTargets::RESPONSE_HEADERS,
                Some(4) => RuleTargets::RESPONSE_BODY,
                _ => RuleTargets::ALL,
            };
        }

        let (anchors, pattern) = compile_modsec_operator(op_tok, actions.id)?;
        Regex::new(&pattern).map_err(|e| WafError::InvalidRule {
            rule_id: actions.id,
            reason: e.to_string(),
        })?;

        let severity = actions
            .severity
            .unwrap_or_else(|| score_to_severity(actions.score.unwrap_or(5)));

        rules.push(CustomRuleSpec {
            id: actions.id,
            category: RuleCategory::Custom,
            severity,
            paranoia_level: actions.paranoia_level.unwrap_or(1).clamp(1, 4),
            targets,
            description: actions
                .description
                .unwrap_or_else(|| format!("ModSecurity custom rule {}", actions.id)),
            anchors,
            pattern,
        });
    }

    Ok(rules)
}

fn join_modsec_continuations(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for raw_line in content.lines() {
        let trimmed_end = raw_line.trim_end();
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            current.push_str(without_slash.trim_start());
            current.push(' ');
        } else if current.is_empty() {
            out.push(raw_line.to_owned());
        } else {
            current.push_str(raw_line.trim_start());
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn tokenize_modsec_line(line: &str) -> Result<Vec<String>, WafError> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0_usize;

    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() {
            i = i.saturating_add(1);
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            i = i.saturating_add(1);
            let mut val = String::new();
            let mut closed = false;
            while let Some(&c) = bytes.get(i) {
                if c == b'\\'
                    && let Some(&next_c) = bytes.get(i.saturating_add(1))
                    && (next_c == quote || next_c == b'\\')
                {
                    val.push(char::from(next_c));
                    i = i.saturating_add(2);
                    continue;
                }
                if c == quote {
                    closed = true;
                    i = i.saturating_add(1);
                    break;
                }
                if let Some(rest) = line.get(i..)
                    && let Some(ch) = rest.chars().next()
                {
                    val.push(ch);
                    i = i.saturating_add(ch.len_utf8());
                } else {
                    break;
                }
            }
            if !closed {
                return Err(WafError::Compilation(
                    "unclosed quote in SecRule directive".to_owned(),
                ));
            }
            tokens.push(val);
        } else {
            let start = i;
            while let Some(&c) = bytes.get(i) {
                if c.is_ascii_whitespace() {
                    break;
                }
                i = i.saturating_add(1);
            }
            if let Some(tok) = line.get(start..i) {
                tokens.push(tok.to_owned());
            }
        }
    }

    Ok(tokens)
}

#[derive(Default)]
struct ModsecActions {
    id: u32,
    phase: Option<u8>,
    score: Option<u32>,
    severity: Option<CrsSeverity>,
    paranoia_level: Option<u8>,
    description: Option<String>,
}

fn parse_modsec_actions(raw_actions: &str) -> Result<ModsecActions, WafError> {
    let mut out = ModsecActions::default();
    let mut has_id = false;

    for item in split_modsec_actions(raw_actions) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (key_raw, val_opt) = match trimmed.split_once(':') {
            Some((k, v)) => (k.trim(), Some(strip_single_quotes(v.trim()))),
            None => (trimmed, None),
        };
        let key = key_raw.to_ascii_lowercase();
        match key.as_str() {
            "id" => {
                let id_str = val_opt.unwrap_or("");
                let id = id_str.parse::<u32>().map_err(|_| WafError::InvalidRule {
                    rule_id: 0,
                    reason: format!("invalid SecRule id '{id_str}'"),
                })?;
                out.id = id;
                has_id = true;
            }
            "phase" => {
                let p_str = val_opt.unwrap_or("");
                let phase = p_str.parse::<u8>().map_err(|_| WafError::InvalidRule {
                    rule_id: out.id,
                    reason: format!("invalid SecRule phase '{p_str}'"),
                })?;
                if !matches!(phase, 1..=4) {
                    return Err(WafError::InvalidRule {
                        rule_id: out.id,
                        reason: format!("unsupported SecRule phase '{phase}'"),
                    });
                }
                out.phase = Some(phase);
            }
            "status" => {
                let st_str = val_opt.unwrap_or("");
                let status = st_str.parse::<u16>().map_err(|_| WafError::InvalidRule {
                    rule_id: out.id,
                    reason: format!("invalid SecRule status '{st_str}'"),
                })?;
                if !(400..=599).contains(&status) {
                    return Err(WafError::InvalidRule {
                        rule_id: out.id,
                        reason: format!("SecRule status '{status}' out of 400..=599 range"),
                    });
                }
            }
            "score" => {
                let sc_str = val_opt.unwrap_or("");
                let score = sc_str.parse::<u32>().map_err(|_| WafError::InvalidRule {
                    rule_id: out.id,
                    reason: format!("invalid SecRule score '{sc_str}'"),
                })?;
                out.score = Some(score);
            }
            "severity" => {
                let sv = val_opt.unwrap_or("").to_ascii_lowercase();
                out.severity = Some(match sv.as_str() {
                    "critical" | "emergency" | "alert" | "5" => CrsSeverity::Critical,
                    "error" | "4" => CrsSeverity::Error,
                    "warning" | "3" => CrsSeverity::Warning,
                    "notice" | "info" | "debug" | "2" | "1" => CrsSeverity::Notice,
                    other => {
                        return Err(WafError::InvalidRule {
                            rule_id: out.id,
                            reason: format!("unknown SecRule severity '{other}'"),
                        });
                    }
                });
            }
            "paranoia_level" => {
                let pl_str = val_opt.unwrap_or("");
                let pl = pl_str.parse::<u8>().map_err(|_| WafError::InvalidRule {
                    rule_id: out.id,
                    reason: format!("invalid SecRule paranoia_level '{pl_str}'"),
                })?;
                out.paranoia_level = Some(pl.clamp(1, 4));
            }
            "tag" => {
                if let Some(tag_val) = val_opt
                    && let Some(pl_part) = tag_val.strip_prefix("paranoia-level/")
                    && let Ok(pl) = pl_part.parse::<u8>()
                {
                    out.paranoia_level = Some(pl.clamp(1, 4));
                }
            }
            "msg" => {
                if let Some(msg) = val_opt {
                    out.description = Some(msg.to_owned());
                }
            }
            "deny" | "block" | "log" | "nolog" | "pass" | "drop" | "auditlog" | "noauditlog"
            | "t" | "capture" | "multiMatch" | "multimatch" | "ver" | "rev" | "maturity"
            | "accuracy" | "setvar" => {}
            _ => {}
        }
    }

    if !has_id {
        return Err(WafError::InvalidRule {
            rule_id: 0,
            reason: "SecRule actions must include 'id:<number>'".to_owned(),
        });
    }

    Ok(out)
}

fn split_modsec_actions(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0_usize;
    let mut in_single_quote = false;
    let mut prev_backslash = false;

    for (idx, ch) in raw.char_indices() {
        if ch == '\'' && !prev_backslash {
            in_single_quote = !in_single_quote;
        } else if ch == ',' && !in_single_quote {
            if let Some(seg) = raw.get(start..idx) {
                parts.push(seg);
            }
            start = idx.saturating_add(1);
        }
        prev_backslash = ch == '\\' && !prev_backslash;
    }
    if let Some(tail) = raw.get(start..) {
        parts.push(tail);
    }
    parts
}

fn strip_single_quotes(s: &str) -> &str {
    s.strip_prefix('\'')
        .and_then(|inner| inner.strip_suffix('\''))
        .unwrap_or(s)
}

fn parse_modsec_variables(vars: &str) -> RuleTargets {
    let mut mask = RuleTargets(0);
    for raw_var in vars.split(['|', ',']) {
        let var = raw_var.trim();
        if var.is_empty() || var.starts_with('!') {
            continue;
        }
        if let Some(t) = parse_target_name(var) {
            mask = mask.union(t);
        } else if let Some((prefix, _)) = var.split_once(':')
            && let Some(t) = parse_target_name(prefix)
        {
            mask = mask.union(t);
        }
    }
    mask
}

fn compile_modsec_operator(op: &str, _rule_id: u32) -> Result<(Vec<String>, String), WafError> {
    let trimmed = op.trim();
    if let Some(rest) = trimmed.strip_prefix("@rx ") {
        let pat = rest.trim().to_owned();
        let anchors = extract_regex_anchors(&pat);
        return Ok((anchors, pat));
    }
    if let Some(rest) = trimmed.strip_prefix("@contains ") {
        let lit = rest.trim();
        return Ok((vec![lit.to_owned()], regex::escape(lit)));
    }
    if let Some(rest) = trimmed.strip_prefix("@streq ") {
        let lit = rest.trim();
        return Ok((vec![lit.to_owned()], format!("^{}$", regex::escape(lit))));
    }
    if let Some(rest) = trimmed.strip_prefix("@beginsWith ") {
        let lit = rest.trim();
        return Ok((vec![lit.to_owned()], format!("^{}", regex::escape(lit))));
    }
    if let Some(rest) = trimmed.strip_prefix("@endsWith ") {
        let lit = rest.trim();
        return Ok((vec![lit.to_owned()], format!("{}$", regex::escape(lit))));
    }
    if let Some(rest) = trimmed.strip_prefix("@pm ") {
        let words: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
        let escaped: Vec<String> = words.iter().map(|w| regex::escape(w)).collect();
        let pat = format!("(?i)(?:{})", escaped.join("|"));
        return Ok((words, pat));
    }

    // Default ModSecurity operator is `@rx`.
    let pat = trimmed.to_owned();
    let anchors = extract_regex_anchors(&pat);
    Ok((anchors, pat))
}

/// Extracts literal Aho-Corasick pre-filter anchor(s) from a linear-time regex pattern using
/// `regex_syntax`'s HIR so quantified/optional groups and inline flags are handled soundly.
#[must_use]
pub fn extract_regex_anchors(pattern: &str) -> Vec<String> {
    let Ok(hir) = regex_syntax::ParserBuilder::new().build().parse(pattern) else {
        return Vec::new();
    };
    let (_, Some(anchors)) = extract_hir_anchors(&hir, 0) else {
        return Vec::new();
    };
    anchors
}

const MAX_REGEX_HIR_DEPTH: usize = 64;
const MAX_REGEX_ALT_ANCHORS: usize = 32;

/// Returns `(exact_literal_if_fixed, mandatory_anchor_set)` for `hir`.
///
/// - `exact_literal_if_fixed == Some(s)` means EVERY match of `hir` is identically `s`
///   (case-insensitive ASCII), so adjacent exact runs in a `Concat` can be concatenated safely.
/// - `mandatory_anchor_set == Some(set)` means EVERY match of `hir` contains at least one
///   non-empty substring from `set`.
fn extract_hir_anchors(hir: &Hir, depth: usize) -> (Option<String>, Option<Vec<String>>) {
    if depth > MAX_REGEX_HIR_DEPTH {
        return (None, None);
    }

    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => (Some(String::new()), None),
        HirKind::Literal(lit) => {
            let Ok(text) = std::str::from_utf8(&lit.0) else {
                return (None, None);
            };
            if text.is_empty() {
                return (Some(String::new()), None);
            }
            let lowered = text.to_ascii_lowercase();
            (Some(lowered.clone()), Some(vec![lowered]))
        }
        HirKind::Class(cls) => {
            if let Some(ch) = single_ascii_class_char(cls) {
                let s = ch.to_string();
                (Some(s.clone()), Some(vec![s]))
            } else {
                (None, None)
            }
        }
        HirKind::Capture(cap) => extract_hir_anchors(&cap.sub, depth.saturating_add(1)),
        HirKind::Repetition(rep) => {
            if rep.min == 0 {
                return (None, None);
            }
            let (sub_exact, sub_anchors) = extract_hir_anchors(&rep.sub, depth.saturating_add(1));
            if rep.min == 1 && rep.max == Some(1) {
                return (sub_exact, sub_anchors);
            }
            if let Some(ref ex) = sub_exact
                && !ex.is_empty()
            {
                let repeat_count = usize::try_from(rep.min).unwrap_or(1).min(8);
                let repeated = ex.repeat(repeat_count);
                let exact = (rep.max == Some(rep.min) && rep.min <= 8).then(|| repeated.clone());
                return (exact, Some(vec![repeated]));
            }
            (None, sub_anchors)
        }
        HirKind::Concat(parts) => {
            let mut all_exact = Some(String::new());
            let mut run = String::new();
            let mut candidates: Vec<Vec<String>> = Vec::new();

            for part in parts {
                let (p_exact, p_anchors) = extract_hir_anchors(part, depth.saturating_add(1));
                if let Some(ex) = p_exact {
                    run.push_str(&ex);
                    if let Some(ref mut ae) = all_exact {
                        ae.push_str(&ex);
                    }
                } else {
                    if !run.is_empty() {
                        candidates.push(vec![std::mem::take(&mut run)]);
                    } else {
                        run.clear();
                    }
                    all_exact = None;
                }
                if let Some(pa) = p_anchors
                    && !pa.is_empty()
                {
                    candidates.push(pa);
                }
            }
            if !run.is_empty() {
                candidates.push(vec![run]);
            }

            let best = select_best_anchor_set(candidates);
            (all_exact, best)
        }
        HirKind::Alternation(branches) => {
            if branches.is_empty() {
                return (None, None);
            }
            if branches.len() == 1
                && let Some(only) = branches.first()
            {
                return extract_hir_anchors(only, depth.saturating_add(1));
            }
            let mut merged: Vec<String> = Vec::new();
            for branch in branches {
                let (_, Some(branch_anchors)) =
                    extract_hir_anchors(branch, depth.saturating_add(1))
                else {
                    return (None, None);
                };
                for anchor in branch_anchors {
                    if !anchor.is_empty() && !merged.contains(&anchor) {
                        merged.push(anchor);
                        if merged.len() > MAX_REGEX_ALT_ANCHORS {
                            return (None, None);
                        }
                    }
                }
            }
            if merged.is_empty() {
                (None, None)
            } else {
                (None, Some(merged))
            }
        }
    }
}

fn single_ascii_class_char(cls: &Class) -> Option<char> {
    match cls {
        Class::Unicode(unicode) => {
            let ranges = unicode.ranges();
            if ranges.len() == 1
                && let Some(r) = ranges.first()
                && r.start() == r.end()
                && r.start().is_ascii()
            {
                return Some(r.start().to_ascii_lowercase());
            }
            if ranges.len() == 2
                && let (Some(r1), Some(r2)) = (ranges.first(), ranges.get(1))
                && r1.start() == r1.end()
                && r2.start() == r2.end()
                && r1.start().is_ascii_alphabetic()
                && r2.start().is_ascii_alphabetic()
                && r1.start().eq_ignore_ascii_case(&r2.start())
            {
                return Some(r1.start().to_ascii_lowercase());
            }
            None
        }
        Class::Bytes(bytes) => {
            let ranges = bytes.ranges();
            if ranges.len() == 1
                && let Some(r) = ranges.first()
                && r.start() == r.end()
                && r.start().is_ascii()
            {
                return Some(char::from(r.start()).to_ascii_lowercase());
            }
            if ranges.len() == 2
                && let (Some(r1), Some(r2)) = (ranges.first(), ranges.get(1))
                && r1.start() == r1.end()
                && r2.start() == r2.end()
                && r1.start().is_ascii_alphabetic()
                && r2.start().is_ascii_alphabetic()
                && r1.start().eq_ignore_ascii_case(&r2.start())
            {
                return Some(char::from(r1.start()).to_ascii_lowercase());
            }
            None
        }
    }
}

fn select_best_anchor_set(candidates: Vec<Vec<String>>) -> Option<Vec<String>> {
    let mut best: Option<(usize, usize, Vec<String>)> = None;

    for mut cand in candidates {
        cand.retain(|s| !s.is_empty());
        if cand.is_empty() {
            continue;
        }
        let min_len = cand.iter().map(String::len).min().unwrap_or(0);
        let single_char_slash = cand.len() == 1 && cand.first().is_some_and(|s| s == "/");
        if min_len == 0 || single_char_slash {
            continue;
        }
        let is_better = match best {
            None => true,
            Some((best_min_len, best_count, _)) => {
                // Prefer fewer branches (single anchor > multi-branch) and longer min literal length,
                // prioritizing multi-char anchors (len >= 2) over single-char anchors.
                let cand_multi = min_len >= 2;
                let best_multi = best_min_len >= 2;
                if cand_multi != best_multi {
                    cand_multi
                } else if cand.len() != best_count && (cand.len() == 1 || best_count == 1) {
                    cand.len() < best_count
                } else if min_len != best_min_len {
                    min_len > best_min_len
                } else {
                    cand.len() < best_count
                }
            }
        };
        if is_better {
            best = Some((min_len, cand.len(), cand));
        }
    }

    best.map(|(_, _, anchors)| anchors)
}
