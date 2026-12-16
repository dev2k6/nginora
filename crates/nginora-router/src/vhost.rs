//! 5-tier Nginx `server_name` virtual host router (`VirtualHostRouter`).
//!
//! Matches `docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md` §4.2 and `docs/ROUTING_AND_PROXY_ENGINE.md` §1.1:
//! 1. Tier 1 — Exact Name (`AHashMap<Box<str>, ServerId>`, $O(k)$, zero alloc)
//! 2. Tier 2 — Longest Leading Wildcard (`ReversedDomainTrie`, multi-level subdomains, $O(k)$, zero alloc)
//! 3. Tier 3 — Longest Trailing Wildcard (`ForwardDomainTrie`, $O(k)$, zero alloc)
//! 4. Tier 4 — Regular Expressions (`~` linear-time `RegexSet` in declaration order; captures extracted only if present)
//! 5. Tier 5 — `default_server` fallback for the listener

use ahash::AHashMap;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::{
    MAX_REGEX_DFA_SIZE_LIMIT, MAX_REGEX_SET_DFA_SIZE_LIMIT, MAX_REGEX_SET_SIZE_LIMIT,
    MAX_REGEX_SIZE_LIMIT, RouterError, ServerId,
};

/// Which of the 5 Nginx `server_name` precedence tiers matched an incoming request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMatchTier {
    /// Tier 1: Exact `server_name` match.
    Exact,
    /// Tier 2: Longest leading wildcard (`*.example.com`).
    LeadingWildcard,
    /// Tier 3: Longest trailing wildcard (`www.example.*`).
    TrailingWildcard,
    /// Tier 4: Regular expression (`~pattern`) in declaration order.
    Regex,
    /// Tier 5: Listener `default_server` fallback.
    DefaultServer,
}

/// Result of matching a `Host` header against a [`VirtualHostRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMatch {
    /// Winning virtual host identifier.
    pub server_id: ServerId,
    /// Precedence tier that selected this virtual host.
    pub tier: HostMatchTier,
    /// The pattern or name that matched (for `$server_name` and `explain-route`).
    pub matched_pattern: Box<str>,
    /// Numbered regex captures (`$1`..`$9`), empty unless a capturing Tier-4 regex matched.
    pub captures: SmallVec<[Box<str>; 4]>,
    /// Named regex captures (`(?<subdomain>...)`), empty unless a named-capturing Tier-4 regex matched.
    pub named_captures: SmallVec<[(Box<str>, Box<str>); 2]>,
}

/// Zero-allocation fast-path host match result (no captures allocated when Tiers 1–3/5 or
/// non-capturing Tier-4 regex match).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastHostMatch<'a> {
    /// Winning virtual host identifier.
    pub server_id: ServerId,
    /// Precedence tier that selected this virtual host.
    pub tier: HostMatchTier,
    /// The matched `server_name` pattern.
    pub matched_pattern: &'a str,
    /// Index into `regex_hosts` if a capturing Tier-4 regex matched and needs capture extraction.
    pub capturing_regex_index: Option<usize>,
}

/// Input entry used to build a per-listener [`VirtualHostRouter`].
#[derive(Debug, Clone)]
pub struct VirtualHostEntry<'a> {
    /// Server identifier.
    pub server_id: ServerId,
    /// Configured `server_name` values.
    pub server_names: &'a [String],
    /// Whether this server is marked `default_server` on the listener.
    pub default_server: bool,
}

#[derive(Debug, Clone)]
struct CompiledHostRegex {
    server_id: ServerId,
    pattern: Box<str>,
    regex: Regex,
    has_captures: bool,
    named_groups: Box<[(usize, Box<str>)]>,
}

#[derive(Debug, Clone)]
struct DomainTrieNode {
    label: Box<str>,
    value: Option<(ServerId, Box<str>)>,
    children: Box<[DomainTrieNode]>,
}

impl DomainTrieNode {
    fn lookup_child(&self, label: &str) -> Option<&Self> {
        let idx = self
            .children
            .binary_search_by(|child| child.label.as_ref().cmp(label))
            .ok()?;
        self.children.get(idx)
    }
}

/// Builder helper for label-based domain tries (converted to compact immutable slices on finish).
#[derive(Debug, Default)]
struct DomainTrieBuilder {
    value: Option<(ServerId, Box<str>)>,
    children: std::collections::BTreeMap<String, DomainTrieBuilder>,
}

impl DomainTrieBuilder {
    fn insert<'a>(
        &mut self,
        labels: impl Iterator<Item = &'a str>,
        server_id: ServerId,
        pattern: &str,
    ) {
        let mut cur = self;
        for label in labels {
            cur = cur.children.entry(label.to_owned()).or_default();
        }
        // First declared server wins on duplicate wildcard pattern (Nginx behavior).
        if cur.value.is_none() {
            cur.value = Some((server_id, pattern.into()));
        }
    }

    fn build(self) -> Box<[DomainTrieNode]> {
        self.children
            .into_iter()
            .map(|(label, child)| {
                let value = child.value;
                let children = build_children(child.children);
                DomainTrieNode {
                    label: label.into_boxed_str(),
                    value,
                    children,
                }
            })
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }
}

fn build_children(
    map: std::collections::BTreeMap<String, DomainTrieBuilder>,
) -> Box<[DomainTrieNode]> {
    map.into_iter()
        .map(|(label, child)| {
            let value = child.value;
            let children = build_children(child.children);
            DomainTrieNode {
                label: label.into_boxed_str(),
                value,
                children,
            }
        })
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

/// Label-based reversed-domain trie for Tier-2 leading wildcards (`*.api.example.com`).
#[derive(Debug, Clone, Default)]
struct ReversedDomainTrie {
    roots: Box<[DomainTrieNode]>,
}

impl ReversedDomainTrie {
    fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Walks host labels right-to-left (`com`, `example`, `api`, ...), requiring at least one
    /// remaining subdomain label before accepting a wildcard match. Zero heap allocations.
    fn longest_match(&self, host: &str) -> Option<(ServerId, &str)> {
        if self.roots.is_empty() || host.is_empty() {
            return None;
        }
        let mut iter = host.rsplit('.').peekable();
        let first_label = iter.next()?;
        let root_idx = self
            .roots
            .binary_search_by(|node| node.label.as_ref().cmp(first_label))
            .ok()?;
        let mut node = self.roots.get(root_idx)?;
        let mut best: Option<(ServerId, &str)> = None;

        loop {
            // `*.suffix` matches only when at least one subdomain label remains to the left.
            if iter.peek().is_some() {
                if let Some((id, ref pat)) = node.value {
                    best = Some((id, pat));
                }
            } else {
                break;
            }
            let Some(next_label) = iter.next() else {
                break;
            };
            let Some(child) = node.lookup_child(next_label) else {
                break;
            };
            node = child;
        }

        best
    }
}

/// Label-based forward-domain trie for Tier-3 trailing wildcards (`www.example.*`).
#[derive(Debug, Clone, Default)]
struct ForwardDomainTrie {
    roots: Box<[DomainTrieNode]>,
}

impl ForwardDomainTrie {
    fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Walks host labels left-to-right (`www`, `example`, ...), requiring at least one
    /// remaining trailing label before accepting a wildcard match. Zero heap allocations.
    fn longest_match(&self, host: &str) -> Option<(ServerId, &str)> {
        if self.roots.is_empty() || host.is_empty() {
            return None;
        }
        let mut iter = host.split('.').peekable();
        let first_label = iter.next()?;
        let root_idx = self
            .roots
            .binary_search_by(|node| node.label.as_ref().cmp(first_label))
            .ok()?;
        let mut node = self.roots.get(root_idx)?;
        let mut best: Option<(ServerId, &str)> = None;

        loop {
            // `prefix.*` matches only when at least one trailing label remains to the right.
            if iter.peek().is_some() {
                if let Some((id, ref pat)) = node.value {
                    best = Some((id, pat));
                }
            } else {
                break;
            }
            let Some(next_label) = iter.next() else {
                break;
            };
            let Some(child) = node.lookup_child(next_label) else {
                break;
            };
            node = child;
        }

        best
    }
}

/// Immutable per-listener 5-tier `server_name` virtual host router.
#[derive(Debug, Clone)]
pub struct VirtualHostRouter {
    /// Tier 1: Exact hostname map (lowercase ASCII, port stripped).
    exact: AHashMap<Box<str>, (ServerId, Box<str>)>,
    /// Tier 2: Reversed-label trie for leading wildcards (`*.api.example.com`).
    leading_wildcards: ReversedDomainTrie,
    /// Tier 3: Forward-label trie for trailing wildcards (`www.example.*`).
    trailing_wildcards: ForwardDomainTrie,
    /// Tier 4: Linear-time `RegexSet` pre-screen + declaration-ordered regex list.
    regex_set: Option<RegexSet>,
    regex_hosts: Box<[CompiledHostRegex]>,
    /// Tier 5: Default fallback server for this listener.
    default_server: ServerId,
    default_server_name: Box<str>,
}

impl VirtualHostRouter {
    /// Compiles a list of server definitions bound to a single listener into a [`VirtualHostRouter`].
    pub fn compile(entries: &[VirtualHostEntry<'_>]) -> Result<Self, RouterError> {
        let first = entries.first().ok_or(RouterError::EmptyVirtualHostList)?;

        // Determine default server (explicit `default_server`, else first declared server).
        let mut default_server = first.server_id;
        let mut default_server_name: Box<str> =
            first.server_names.first().map_or("", String::as_str).into();
        let mut explicit_default_seen = false;

        for entry in entries {
            if entry.default_server {
                if explicit_default_seen {
                    return Err(RouterError::DuplicateDefaultServer);
                }
                explicit_default_seen = true;
                default_server = entry.server_id;
                default_server_name = entry.server_names.first().map_or("", String::as_str).into();
            }
        }

        let mut exact: AHashMap<Box<str>, (ServerId, Box<str>)> = AHashMap::new();
        let mut leading_builder = DomainTrieBuilder::default();
        let mut trailing_builder = DomainTrieBuilder::default();
        let mut regex_patterns: Vec<String> = Vec::new();
        let mut regex_hosts: Vec<CompiledHostRegex> = Vec::new();

        for entry in entries {
            for raw_name in entry.server_names {
                if let Some(pat) = raw_name.strip_prefix('~') {
                    // Nginx server_name regexes are case-insensitive (PCRE_CASELESS) on hostnames.
                    let re = RegexBuilder::new(pat)
                        .case_insensitive(true)
                        .size_limit(MAX_REGEX_SIZE_LIMIT)
                        .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .map_err(|err| RouterError::InvalidRegex {
                            pattern: raw_name.clone(),
                            reason: err.to_string(),
                        })?;
                    let has_captures = re.captures_len() > 1;
                    let named_groups: Box<[(usize, Box<str>)]> = re
                        .capture_names()
                        .enumerate()
                        .filter_map(|(idx, opt_name)| opt_name.map(|name| (idx, name.into())))
                        .collect::<Vec<_>>()
                        .into_boxed_slice();
                    regex_patterns.push(format!("(?i:{pat})"));
                    regex_hosts.push(CompiledHostRegex {
                        server_id: entry.server_id,
                        pattern: raw_name.as_str().into(),
                        regex: re,
                        has_captures,
                        named_groups,
                    });
                } else {
                    let lower = raw_name.to_ascii_lowercase();
                    if let Some(suffix) = lower.strip_prefix("*.") {
                        if !suffix.is_empty() {
                            leading_builder.insert(suffix.rsplit('.'), entry.server_id, raw_name);
                        }
                    } else if let Some(domain) = lower.strip_prefix('.') {
                        // Nginx `.example.com` shorthand: matches BOTH exact `example.com` (Tier 1)
                        // AND leading wildcard `*.example.com` (Tier 2).
                        if !domain.is_empty() {
                            exact
                                .entry(domain.into())
                                .or_insert_with(|| (entry.server_id, raw_name.as_str().into()));
                            leading_builder.insert(domain.rsplit('.'), entry.server_id, raw_name);
                        }
                    } else if let Some(prefix) = lower.strip_suffix(".*") {
                        if !prefix.is_empty() {
                            trailing_builder.insert(prefix.split('.'), entry.server_id, raw_name);
                        }
                    } else {
                        // Exact match (including `""` for empty Host header).
                        let key = lower.strip_suffix('.').unwrap_or(&lower);
                        exact
                            .entry(key.into())
                            .or_insert_with(|| (entry.server_id, raw_name.as_str().into()));
                    }
                }
            }
        }

        let regex_set = if regex_patterns.is_empty() {
            None
        } else {
            Some(
                RegexSetBuilder::new(&regex_patterns)
                    .size_limit(MAX_REGEX_SET_SIZE_LIMIT)
                    .dfa_size_limit(MAX_REGEX_SET_DFA_SIZE_LIMIT)
                    .build()
                    .map_err(|err| RouterError::InvalidRegex {
                        pattern: "server_name regex set".to_owned(),
                        reason: err.to_string(),
                    })?,
            )
        };

        Ok(Self {
            exact,
            leading_wildcards: ReversedDomainTrie {
                roots: leading_builder.build(),
            },
            trailing_wildcards: ForwardDomainTrie {
                roots: trailing_builder.build(),
            },
            regex_set,
            regex_hosts: regex_hosts.into_boxed_slice(),
            default_server,
            default_server_name,
        })
    }

    /// Zero-allocation fast-path lookup of a raw `Host` header across all 5 Nginx tiers.
    ///
    /// Performs **0 heap allocations** for all hostnames `<= 256` bytes across Tiers 1, 2, 3, 5,
    /// and non-capturing Tier 4 regexes.
    #[must_use]
    pub fn match_host_fast<'a>(&'a self, raw_host: &str) -> FastHostMatch<'a> {
        let stripped = strip_host_port_and_trailing_dot(raw_host);
        let mut stack_buf = [0u8; 256];
        if stripped.len() <= stack_buf.len()
            && let Some(norm) = ascii_lowercase_into(stripped, &mut stack_buf)
        {
            return self.match_normalized_fast(norm);
        }
        // Rare fallback for oversized (> 256 bytes) hostnames.
        let owned = stripped.to_ascii_lowercase();
        self.match_normalized_fast(&owned)
    }

    /// Full lookup returning [`HostMatch`] including any extracted Tier-4 regex captures.
    #[must_use]
    pub fn match_host(&self, raw_host: &str) -> HostMatch {
        let stripped = strip_host_port_and_trailing_dot(raw_host);
        let mut stack_buf = [0u8; 256];
        let owned_fallback;
        let norm: &str = if stripped.len() <= stack_buf.len() {
            match ascii_lowercase_into(stripped, &mut stack_buf) {
                Some(s) => s,
                None => {
                    owned_fallback = stripped.to_ascii_lowercase();
                    &owned_fallback
                }
            }
        } else {
            owned_fallback = stripped.to_ascii_lowercase();
            &owned_fallback
        };

        let fast = self.match_normalized_fast(norm);
        let mut captures = SmallVec::new();
        let mut named_captures = SmallVec::new();

        if let Some(regex_idx) = fast.capturing_regex_index
            && let Some(compiled) = self.regex_hosts.get(regex_idx)
            && let Some(caps) = compiled.regex.captures(norm)
        {
            for i in 1..caps.len() {
                let text = caps.get(i).map_or("", |m| m.as_str());
                captures.push(text.into());
            }
            for (group_idx, name) in &compiled.named_groups {
                if let Some(m) = caps.get(*group_idx) {
                    named_captures.push((name.clone(), m.as_str().into()));
                }
            }
        }

        HostMatch {
            server_id: fast.server_id,
            tier: fast.tier,
            matched_pattern: fast.matched_pattern.into(),
            captures,
            named_captures,
        }
    }

    /// Returns the listener's Tier-5 default fallback server ID.
    #[must_use]
    pub const fn default_server(&self) -> ServerId {
        self.default_server
    }

    fn match_normalized_fast<'a>(&'a self, host: &str) -> FastHostMatch<'a> {
        // Tier 1: Exact match
        if let Some((id, pat)) = self.exact.get(host) {
            return FastHostMatch {
                server_id: *id,
                tier: HostMatchTier::Exact,
                matched_pattern: pat,
                capturing_regex_index: None,
            };
        }

        // Tier 2: Longest leading wildcard (`*.example.com`)
        if !self.leading_wildcards.is_empty()
            && let Some((id, pat)) = self.leading_wildcards.longest_match(host)
        {
            return FastHostMatch {
                server_id: id,
                tier: HostMatchTier::LeadingWildcard,
                matched_pattern: pat,
                capturing_regex_index: None,
            };
        }

        // Tier 3: Longest trailing wildcard (`www.example.*`)
        if !self.trailing_wildcards.is_empty()
            && let Some((id, pat)) = self.trailing_wildcards.longest_match(host)
        {
            return FastHostMatch {
                server_id: id,
                tier: HostMatchTier::TrailingWildcard,
                matched_pattern: pat,
                capturing_regex_index: None,
            };
        }

        // Tier 4: Linear-time RegexSet in strict declaration order
        if let Some(ref set) = self.regex_set
            && let Some(idx) = set.matches(host).iter().next()
            && let Some(compiled) = self.regex_hosts.get(idx)
        {
            return FastHostMatch {
                server_id: compiled.server_id,
                tier: HostMatchTier::Regex,
                matched_pattern: &compiled.pattern,
                capturing_regex_index: if compiled.has_captures {
                    Some(idx)
                } else {
                    None
                },
            };
        }

        // Tier 5: Default server fallback
        FastHostMatch {
            server_id: self.default_server,
            tier: HostMatchTier::DefaultServer,
            matched_pattern: &self.default_server_name,
            capturing_regex_index: None,
        }
    }
}

/// Normalizes a raw HTTP `Host` header: strips `:port` (preserving IPv6 `[::1]`) and trailing `.`.
#[must_use]
pub fn strip_host_port_and_trailing_dot(raw_host: &str) -> &str {
    let trimmed = raw_host.trim();
    let without_port = if trimmed.starts_with('[') {
        // IPv6 literal, e.g. `[::1]:8080` or `[::1]`
        match trimmed.find(']') {
            Some(end) => trimmed.get(..=end).unwrap_or(trimmed),
            None => trimmed,
        }
    } else {
        match trimmed.rsplit_once(':') {
            Some((host_part, port_part))
                if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) =>
            {
                host_part
            }
            _ => trimmed,
        }
    };
    without_port.strip_suffix('.').unwrap_or(without_port)
}

/// Normalizes a raw HTTP `Host` header to lowercase ASCII (port & trailing dot stripped).
#[must_use]
pub fn normalize_host(raw_host: &str) -> String {
    strip_host_port_and_trailing_dot(raw_host).to_ascii_lowercase()
}

/// Validates a raw HTTP `Host` header against RFC 9110 `Host = uri-host [ ":" port ]` syntax
/// (rejecting `@`, `/`, `?`, `#`, `\`, whitespace, control bytes, non-ASCII, malformed IPv6,
/// and invalid ports) and returns the normalized lowercase hostname (port & trailing dot stripped).
///
/// Empty `""` is permitted for HTTP/1.0 requests lacking a `Host` header; callers enforcing
/// HTTP/1.1 mandatory `Host` should check `.is_empty()` separately.
pub fn validate_and_normalize_host(raw_host: &str) -> Result<String, RouterError> {
    if raw_host.is_empty() {
        return Ok(String::new());
    }
    if !is_valid_host(raw_host) {
        return Err(RouterError::InvalidHost {
            host: raw_host.to_owned(),
        });
    }
    Ok(normalize_host(raw_host))
}

/// Returns `true` iff `raw_host` conforms to safe RFC 9110 `Host` syntax (no `@`, `/`, `?`,
/// `#`, `\`, whitespace, control bytes, non-ASCII, or malformed port/IPv6 literal).
#[must_use]
pub fn is_valid_host(raw_host: &str) -> bool {
    if raw_host.is_empty() {
        return true;
    }
    // Reject any whitespace, control bytes, non-ASCII, or URI authority/path/query/fragment delimiters.
    if raw_host.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7F
            || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\' | b'<' | b'>' | b'"')
    }) {
        return false;
    }

    if let Some(rest) = raw_host.strip_prefix('[') {
        let Some((ipv6_inner, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if ipv6_inner.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if after_bracket.is_empty() {
            return true;
        }
        let Some(port_str) = after_bracket.strip_prefix(':') else {
            return false;
        };
        return is_valid_port(port_str);
    }

    if raw_host.contains('[') || raw_host.contains(']') {
        return false;
    }

    let host_part = match raw_host.rsplit_once(':') {
        Some((h, port_str)) => {
            if !is_valid_port(port_str) || h.contains(':') {
                return false;
            }
            h
        }
        None => raw_host,
    };

    let host_no_dot = host_part.strip_suffix('.').unwrap_or(host_part);
    if host_no_dot.is_empty() || host_no_dot.starts_with('.') || host_no_dot.contains("..") {
        return false;
    }

    host_no_dot
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_valid_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.len() <= 5
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok()
}

fn ascii_lowercase_into<'a>(input: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    let dest = buf.get_mut(..input.len())?;
    for (slot, &b) in dest.iter_mut().zip(input.as_bytes()) {
        *slot = b.to_ascii_lowercase();
    }
    std::str::from_utf8(dest).ok()
}
