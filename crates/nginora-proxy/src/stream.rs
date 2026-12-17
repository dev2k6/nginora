//! Layer-4 TCP/UDP `stream {}` proxy runtime and SNI `ssl_preread` routing.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ahash::AHashMap;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use ipnet::IpNet;
use nginora_config::{
    AccessRule, LbAlgorithm, MapConfig, RuntimeOverlay, StreamConfig, StreamListenConfig,
    StreamServerConfig,
};
use nginora_waf::tls_fingerprint::{
    ClientHelloScanRef, MAX_CLIENT_HELLO_BYTES, scan_client_hello_cow,
};
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
#[cfg(unix)]
use pingora_core::server::ListenFds;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::Service;
use regex::{Regex, RegexBuilder};
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, warn};

use crate::proxy_protocol::{
    PP_V2_HEADER_LEN, PP_V2_MAX_PAYLOAD_LEN, PP_V2_SIG, ProxyProtocolScan, scan_proxy_protocol,
};
use crate::upstream::{
    ActiveConnGuard, PeerSelectInput, UpstreamPool, canonicalize_ssrf_ip, check_ssrf_cidrs,
    parse_peer_socket_addr,
};

/// Default `proxy_connect_timeout` for L4 stream upstreams.
const DEFAULT_STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// Default `proxy_timeout` inactivity timeout for L4 stream sessions.
const DEFAULT_STREAM_PROXY_TIMEOUT: Duration = Duration::from_secs(600);
/// Default maximum concurrent L4 stream connections across listeners.
pub const DEFAULT_STREAM_MAX_CONNECTIONS: usize = 16_384;
/// Default maximum concurrent UDP NAT sessions per listener.
pub const DEFAULT_STREAM_MAX_UDP_SESSIONS: usize = 16_384;
/// Maximum UDP datagram payload size read per packet.
const MAX_UDP_DATAGRAM_BYTES: usize = 65_535;
/// Maximum inbound PROXY protocol header scan buffer size.
const MAX_INBOUND_PP_BYTES: usize = PP_V2_HEADER_LEN + PP_V2_MAX_PAYLOAD_LEN;
/// Minimum interval for UDP NAT idle reaper sweeps.
const MIN_UDP_REAPER_INTERVAL: Duration = Duration::from_millis(100);
/// Maximum interval for UDP NAT idle reaper sweeps.
const MAX_UDP_REAPER_INTERVAL: Duration = Duration::from_secs(5);

/// Monotonic millisecond clock relative to `origin`.
fn monotonic_ms(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Pre-compiled access control rule (`allow`/`deny`) for L4 stream listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledAccessRule {
    /// Permit all client IP addresses (`allow all;`).
    AllowAll,
    /// Deny all client IP addresses (`deny all;`).
    DenyAll,
    /// Permit client IP addresses matching CIDR/host (`allow <cidr>;`).
    AllowNet(IpNet),
    /// Deny client IP addresses matching CIDR/host (`deny <cidr>;`).
    DenyNet(IpNet),
}

impl CompiledAccessRule {
    fn from_ir(rule: &AccessRule) -> Option<Self> {
        match rule {
            AccessRule::Allow(raw) => {
                let trimmed = raw.trim();
                if trimmed.eq_ignore_ascii_case("all") {
                    Some(Self::AllowAll)
                } else {
                    parse_ip_or_cidr(trimmed).map(Self::AllowNet)
                }
            }
            AccessRule::Deny(raw) => {
                let trimmed = raw.trim();
                if trimmed.eq_ignore_ascii_case("all") {
                    Some(Self::DenyAll)
                } else {
                    parse_ip_or_cidr(trimmed).map(Self::DenyNet)
                }
            }
        }
    }
}

fn parse_ip_or_cidr(raw: &str) -> Option<IpNet> {
    if let Ok(net) = raw.parse::<IpNet>() {
        return Some(net);
    }
    raw.parse::<IpAddr>().ok().map(IpNet::from)
}

fn is_client_ip_allowed(rules: &[CompiledAccessRule], ip: IpAddr) -> bool {
    for rule in rules {
        match rule {
            CompiledAccessRule::AllowAll => return true,
            CompiledAccessRule::DenyAll => return false,
            CompiledAccessRule::AllowNet(net) => {
                if net.contains(&ip) {
                    return true;
                }
            }
            CompiledAccessRule::DenyNet(net) => {
                if net.contains(&ip) {
                    return false;
                }
            }
        }
    }
    true
}

/// Pre-compiled L4 `server {}` configuration inside [`CompiledStreamSnapshot`].
#[derive(Debug, Clone)]
pub struct CompiledStreamServer {
    /// Listeners bound to this L4 server block.
    pub listens: Vec<StreamListenConfig>,
    /// Target upstream name, variable expression, or direct `host:port` / `unix:/path`.
    pub proxy_pass: Option<String>,
    /// Send outbound HAProxy PROXY protocol header to upstream (`proxy_protocol on|off;`).
    pub proxy_protocol: bool,
    /// Upstream TCP connect timeout (`proxy_connect_timeout`).
    pub proxy_connect_timeout: Duration,
    /// Bidirectional inactivity timeout (`proxy_timeout`).
    pub proxy_timeout: Duration,
    /// Enable non-terminating TLS ClientHello SNI peeking (`ssl_preread on|off;`).
    pub ssl_preread: bool,
    /// Pre-compiled `allow`/`deny` CIDR rules evaluated first-match-wins.
    pub access_rules: Vec<CompiledAccessRule>,
}

impl CompiledStreamServer {
    fn from_ir(srv: &StreamServerConfig) -> Self {
        let access_rules = srv
            .access_rules
            .iter()
            .filter_map(CompiledAccessRule::from_ir)
            .collect();
        let ssl_preread = srv.ssl_preread || srv.listens.iter().any(|l| l.ssl_preread);
        Self {
            listens: srv.listens.clone(),
            proxy_pass: srv.proxy_pass.clone(),
            proxy_protocol: srv.proxy_protocol,
            proxy_connect_timeout: srv
                .proxy_connect_timeout
                .map_or(DEFAULT_STREAM_CONNECT_TIMEOUT, |d| {
                    d.as_duration().max(Duration::from_millis(1))
                }),
            proxy_timeout: srv.proxy_timeout.map_or(DEFAULT_STREAM_PROXY_TIMEOUT, |d| {
                d.as_duration().max(Duration::from_millis(1))
            }),
            ssl_preread,
            access_rules,
        }
    }
}

/// Compiled target value inside a L4 `stream { map ... }` table.
#[derive(Debug, Clone)]
pub struct StreamMapTarget {
    /// Raw target expression (`"127.0.0.1:18456"`, `"$ssl_preread_server_name:443"`, `"$1.internal:8443"`).
    pub template: String,
    /// `true` if `template` interpolates any `$` runtime variable (`NGN-AUDIT-003` SSRF check required);
    /// `false` when the operator wrote a static literal address/upstream name.
    pub has_vars: bool,
}

impl StreamMapTarget {
    fn from_raw(raw: &str) -> Self {
        Self {
            has_vars: nginora_config::units::contains_unescaped_var(raw),
            template: raw.to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledStreamMapRegex {
    regex: Regex,
    target: StreamMapTarget,
}

/// Compiled `map $source $target { ... }` evaluator for L4 `stream {}` routing.
#[derive(Debug, Clone)]
pub struct CompiledStreamMap {
    source: String,
    hostnames: bool,
    exact: AHashMap<String, StreamMapTarget>,
    leading_wildcards: Box<[(String, StreamMapTarget)]>,
    trailing_wildcards: Box<[(String, StreamMapTarget)]>,
    regex_entries: Box<[CompiledStreamMapRegex]>,
    default_target: Option<StreamMapTarget>,
}

impl CompiledStreamMap {
    fn compile(cfg: &MapConfig) -> Self {
        let hostnames = cfg.hostnames || cfg.source.trim() == "$ssl_preread_server_name";
        let mut exact = AHashMap::new();
        let mut leading = Vec::new();
        let mut trailing = Vec::new();
        let mut regex_entries = Vec::new();

        for (raw_pat, raw_val) in &cfg.entries {
            let target = StreamMapTarget::from_raw(raw_val);
            if let Some(escaped_literal) = raw_pat.strip_prefix('\\') {
                let key = if hostnames {
                    normalize_sni_hostname(escaped_literal)
                } else {
                    escaped_literal.to_ascii_lowercase()
                };
                exact.insert(key, target);
            } else if let Some(pat) = raw_pat.strip_prefix("~*") {
                match RegexBuilder::new(pat)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .dfa_size_limit(1 << 20)
                    .build()
                {
                    Ok(regex) => regex_entries.push(CompiledStreamMapRegex { regex, target }),
                    Err(err) => {
                        warn!(pattern = pat, error = %err, "ignoring invalid stream map ~* regex")
                    }
                }
            } else if let Some(pat) = raw_pat.strip_prefix('~') {
                match RegexBuilder::new(pat)
                    .size_limit(1 << 20)
                    .dfa_size_limit(1 << 20)
                    .build()
                {
                    Ok(regex) => regex_entries.push(CompiledStreamMapRegex { regex, target }),
                    Err(err) => {
                        warn!(pattern = pat, error = %err, "ignoring invalid stream map ~ regex")
                    }
                }
            } else if cfg.hostnames {
                let lower = raw_pat.trim().trim_end_matches('.').to_ascii_lowercase();
                if let Some(suffix) = lower.strip_prefix("*.") {
                    if !suffix.is_empty() {
                        leading.push((format!(".{suffix}"), target));
                    }
                } else if let Some(domain) = lower.strip_prefix('.') {
                    if !domain.is_empty() {
                        exact.insert(domain.to_owned(), target.clone());
                        leading.push((format!(".{domain}"), target));
                    }
                } else if let Some(prefix) = lower.strip_suffix(".*") {
                    if !prefix.is_empty() {
                        trailing.push((format!("{prefix}."), target));
                    }
                } else if !lower.is_empty() {
                    exact.insert(lower, target);
                }
            } else {
                let key = if hostnames {
                    normalize_sni_hostname(raw_pat)
                } else {
                    raw_pat.to_ascii_lowercase()
                };
                if !key.is_empty() || !cfg.entries.is_empty() {
                    exact.insert(key, target);
                }
            }
        }

        // Longest wildcard first per Nginx `map` `hostnames;` precedence.
        leading.sort_by_key(|(pat, _)| std::cmp::Reverse(pat.len()));
        trailing.sort_by_key(|(pat, _)| std::cmp::Reverse(pat.len()));

        let default_target = cfg.default_value.as_deref().map(StreamMapTarget::from_raw);
        Self {
            source: cfg.source.clone(),
            hostnames,
            exact,
            leading_wildcards: leading.into_boxed_slice(),
            trailing_wildcards: trailing.into_boxed_slice(),
            regex_entries: regex_entries.into_boxed_slice(),
            default_target,
        }
    }

    fn lookup<'a>(
        &'a self,
        input: &str,
    ) -> Option<(&'a StreamMapTarget, Option<SmallVec<[String; 4]>>)> {
        let lower = input.to_ascii_lowercase();
        let norm_key = if self.hostnames {
            lower.trim().trim_end_matches('.')
        } else {
            lower.as_str()
        };

        if let Some(val) = self.exact.get(norm_key) {
            return Some((val, None));
        }

        if self.hostnames {
            for (suffix, val) in &self.leading_wildcards {
                if norm_key.ends_with(suffix.as_str()) && norm_key.len() > suffix.len() {
                    return Some((val, None));
                }
            }
            for (prefix, val) in &self.trailing_wildcards {
                if norm_key.starts_with(prefix.as_str()) && norm_key.len() > prefix.len() {
                    return Some((val, None));
                }
            }
        }

        for entry in &self.regex_entries {
            if let Some(caps) = entry.regex.captures(input) {
                if entry.target.has_vars && caps.len() > 1 {
                    let mut extracted = SmallVec::new();
                    for idx in 1..caps.len().min(10) {
                        let val = caps
                            .get(idx)
                            .map_or_else(String::new, |m| m.as_str().to_owned());
                        extracted.push(val);
                    }
                    return Some((&entry.target, Some(extracted)));
                }
                return Some((&entry.target, None));
            }
        }

        self.default_target.as_ref().map(|t| (t, None))
    }
}

/// Immutable compiled L4 `stream {}` snapshot swapped atomically via `ArcSwap` for Tier-1 hot-reload.
#[derive(Debug, Clone)]
pub struct CompiledStreamSnapshot {
    /// Monotonic configuration epoch.
    pub epoch: u64,
    /// Compiled `stream { upstream ... }` clusters.
    pub upstreams: AHashMap<String, Arc<UpstreamPool>>,
    /// Compiled `stream { server ... }` blocks.
    pub servers: Vec<CompiledStreamServer>,
    /// Exact SNI hostname -> upstream/target mapping (from `map $ssl_preread_server_name` or API).
    pub sni_routes: AHashMap<String, String>,
    /// Variable map tables (`$var_name` -> `(sni -> target, default)`).
    pub var_sni_maps: AHashMap<String, (AHashMap<String, String>, Option<String>)>,
    /// Full compiled L4 `map` tables supporting exact, `hostnames;` wildcards, `~`/`~*` regexes, and `default`.
    pub var_maps: AHashMap<String, CompiledStreamMap>,
    /// Maximum concurrent L4 connections allowed by the connection semaphore.
    pub max_connections: usize,
    /// Maximum concurrent UDP NAT sessions per listener.
    pub max_udp_sessions: usize,
    /// SSRF CIDR blocklist enforced on dynamic `$var`/SNI `proxy_pass` targets (`NGN-AUDIT-003`).
    pub upstream_deny_cidrs: Vec<IpNet>,
    /// Trusted peer CIDRs permitted to inject inbound UDP HAProxy PROXY protocol headers (`NGN-AUDIT-019`).
    pub trusted_proxy_cidrs: Vec<IpNet>,
}

impl Default for CompiledStreamSnapshot {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl CompiledStreamSnapshot {
    /// Creates an empty [`CompiledStreamSnapshot`].
    #[must_use]
    pub fn new_empty() -> Self {
        Self {
            epoch: 0,
            upstreams: AHashMap::new(),
            servers: Vec::new(),
            sni_routes: AHashMap::new(),
            var_sni_maps: AHashMap::new(),
            var_maps: AHashMap::new(),
            max_connections: DEFAULT_STREAM_MAX_CONNECTIONS,
            max_udp_sessions: DEFAULT_STREAM_MAX_UDP_SESSIONS,
            upstream_deny_cidrs: nginora_config::default_upstream_deny_cidrs(),
            trusted_proxy_cidrs: Vec::new(),
        }
    }

    /// Compiles a [`CompiledStreamSnapshot`] from `StreamConfig` and an optional [`RuntimeOverlay`].
    #[must_use]
    pub fn compile(cfg: &StreamConfig, overlay: Option<&RuntimeOverlay>) -> Self {
        Self::compile_with_maps(cfg, &[], overlay, 1)
    }

    /// Compiles a [`CompiledStreamSnapshot`] from `StreamConfig`, optional `MapConfig`s
    /// (supporting `map $ssl_preread_server_name $backend { ... }` in `stream {}` or `http {}`),
    /// and an optional overlay.
    #[must_use]
    pub fn compile_with_maps(
        cfg: &StreamConfig,
        maps: &[MapConfig],
        overlay: Option<&RuntimeOverlay>,
        epoch: u64,
    ) -> Self {
        let default_overlay = RuntimeOverlay::default();
        let effective_overlay = overlay.unwrap_or(&default_overlay);
        let clock_origin = Instant::now();

        let mut upstreams = AHashMap::with_capacity(cfg.upstreams.len());
        for (name, up_cfg) in &cfg.upstreams {
            let pool = Arc::new(UpstreamPool::from_config(
                up_cfg,
                effective_overlay,
                false,
                clock_origin,
            ));
            upstreams.insert(name.clone(), pool);
        }

        let servers = cfg
            .servers
            .iter()
            .map(CompiledStreamServer::from_ir)
            .collect();

        let mut sni_routes = AHashMap::new();
        let mut var_sni_maps = AHashMap::new();
        let mut var_maps = AHashMap::new();

        // Compile `stream { map ... }` blocks first, then any fallback `http { map ... }` definitions.
        for m in cfg.maps.iter().chain(maps.iter()) {
            let target_var = m.target.trim().trim_start_matches('$').to_owned();
            if target_var.is_empty() || var_maps.contains_key(&target_var) {
                continue;
            }
            let compiled_map = CompiledStreamMap::compile(m);
            var_maps.insert(target_var.clone(), compiled_map);

            if m.source.trim() == "$ssl_preread_server_name" {
                let mut exact = AHashMap::new();
                for (k, v) in &m.entries {
                    let norm = normalize_sni_hostname(k);
                    if !norm.is_empty() {
                        exact.insert(norm.clone(), v.clone());
                        sni_routes.entry(norm).or_insert_with(|| v.clone());
                    }
                }
                var_sni_maps.insert(target_var, (exact, m.default_value.clone()));
            }
        }

        Self {
            epoch,
            upstreams,
            servers,
            sni_routes,
            var_sni_maps,
            var_maps,
            max_connections: DEFAULT_STREAM_MAX_CONNECTIONS,
            max_udp_sessions: DEFAULT_STREAM_MAX_UDP_SESSIONS,
            upstream_deny_cidrs: nginora_config::default_upstream_deny_cidrs(),
            trusted_proxy_cidrs: Vec::new(),
        }
    }

    /// Overrides the SSRF deny CIDRs enforced on dynamic stream `proxy_pass` targets (`NGN-AUDIT-003`).
    #[must_use]
    pub fn with_upstream_deny_cidrs(mut self, cidrs: Vec<IpNet>) -> Self {
        self.upstream_deny_cidrs = cidrs;
        self
    }

    /// Configures trusted peer CIDRs allowed to supply inbound UDP PROXY protocol headers (`NGN-AUDIT-019`).
    #[must_use]
    pub fn with_trusted_proxy_cidrs(mut self, cidrs: Vec<IpNet>) -> Self {
        self.trusted_proxy_cidrs = cidrs;
        self
    }

    /// Resolves the active [`CompiledStreamServer`] for an immutable `(listen_addr, is_udp)` binding,
    /// preserving listener identity even when `servers` are reordered on Tier-1 reload (`NGN-AUDIT-047`).
    #[must_use]
    pub fn find_server_for_listener(
        &self,
        listen_addr: &str,
        is_udp: bool,
        fallback_idx: usize,
    ) -> Option<&CompiledStreamServer> {
        let mut matched: Vec<&CompiledStreamServer> = self
            .servers
            .iter()
            .filter(|s| {
                s.listens
                    .iter()
                    .any(|l| l.udp == is_udp && l.addr == listen_addr)
            })
            .collect();
        if matched.len() == 1 {
            return matched.pop();
        }
        if let Some(fb) = self.servers.get(fallback_idx)
            && fb
                .listens
                .iter()
                .any(|l| l.udp == is_udp && l.addr == listen_addr)
        {
            return Some(fb);
        }
        matched.into_iter().next()
    }

    /// Registers an exact SNI -> upstream/address route (for `ssl_preread` routing).
    #[must_use]
    pub fn with_sni_route(mut self, sni: impl Into<String>, target: impl Into<String>) -> Self {
        let norm = normalize_sni_hostname(&sni.into());
        if is_valid_sni_hostname(&norm) {
            self.sni_routes.insert(norm, target.into());
        }
        self
    }

    /// Sets the maximum concurrent L4 connections for the bounded semaphore.
    #[must_use]
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections.max(1);
        self
    }

    /// Sets the maximum concurrent UDP NAT sessions per listener.
    #[must_use]
    pub fn with_max_udp_sessions(mut self, max_udp_sessions: usize) -> Self {
        self.max_udp_sessions = max_udp_sessions.max(1);
        self
    }

    /// Resolves the `proxy_pass` target string given optional peeked SNI and client IP.
    #[must_use]
    pub fn resolve_target(
        &self,
        proxy_pass: &str,
        sni: Option<&str>,
        client_ip: IpAddr,
    ) -> Option<String> {
        self.resolve_target_with_origin(proxy_pass, sni, client_ip)
            .map(|(target, _)| target)
    }

    fn resolve_target_with_origin(
        &self,
        proxy_pass: &str,
        sni: Option<&str>,
        client_ip: IpAddr,
    ) -> Option<(String, bool)> {
        let trimmed = proxy_pass.trim();
        if trimmed.is_empty() {
            return None;
        }

        let invalid_sni = sni.is_some()
            && sni.is_none_or(|raw| !is_valid_sni_hostname(&normalize_sni_hostname(raw)));
        let valid_sni = if invalid_sni {
            None
        } else {
            sni.and_then(|raw| {
                let norm = normalize_sni_hostname(raw);
                is_valid_sni_hostname(&norm).then_some(norm)
            })
        };

        if let Some(var_name) = trimmed.strip_prefix('$')
            && !var_name.contains(':')
            && !var_name.contains('$')
        {
            if var_name == "ssl_preread_server_name" {
                if let Some(ref host) = valid_sni {
                    if let Some(mapped) = self.sni_routes.get(host) {
                        return Some((mapped.clone(), true));
                    }
                    return Some((host.clone(), true));
                }
                return None;
            }
            if let Some((resolved, is_dyn)) =
                self.eval_stream_map(var_name, valid_sni.as_deref(), invalid_sni, client_ip, 0)
            {
                let res_trimmed = resolved.trim();
                if res_trimmed.is_empty() || res_trimmed.starts_with(':') {
                    return None;
                }
                return Some((res_trimmed.to_owned(), is_dyn));
            }
            if let Some((exact, default_val)) = self.var_sni_maps.get(var_name) {
                if let Some(ref host) = valid_sni
                    && let Some(mapped) = exact.get(host)
                {
                    let has_vars = nginora_config::units::contains_unescaped_var(mapped);
                    return Some((mapped.clone(), has_vars));
                }
                return default_val.clone().map(|v| {
                    let has_vars = nginora_config::units::contains_unescaped_var(&v);
                    (v, has_vars)
                });
            }
            if let Some(ref host) = valid_sni
                && let Some(mapped) = self.sni_routes.get(host)
            {
                return Some((mapped.clone(), true));
            }
            return None;
        }

        if trimmed.contains('$') {
            let expanded = self.expand_stream_template(
                trimmed,
                valid_sni.as_deref(),
                invalid_sni,
                client_ip,
                None,
                0,
            )?;
            let exp_trimmed = expanded.trim();
            if exp_trimmed.is_empty() || exp_trimmed.starts_with(':') {
                return None;
            }
            return Some((exp_trimmed.to_owned(), true));
        }

        Some((trimmed.to_owned(), false))
    }

    fn eval_stream_map(
        &self,
        var_name: &str,
        valid_sni: Option<&str>,
        invalid_sni: bool,
        client_ip: IpAddr,
        depth: u8,
    ) -> Option<(String, bool)> {
        if depth >= 8 {
            return None;
        }
        let map = self.var_maps.get(var_name)?;
        let src_val = if map.source.contains('$') {
            self.expand_stream_template(
                &map.source,
                valid_sni,
                false,
                client_ip,
                None,
                depth.saturating_add(1),
            )
            .unwrap_or_default()
        } else {
            map.source.clone()
        };

        let (target, captures) = map.lookup(&src_val)?;
        if !target.has_vars {
            return Some((target.template.clone(), false));
        }
        let expanded = self.expand_stream_template(
            &target.template,
            valid_sni,
            invalid_sni,
            client_ip,
            captures.as_deref(),
            depth.saturating_add(1),
        )?;
        Some((expanded, true))
    }

    fn expand_stream_template(
        &self,
        tpl: &str,
        valid_sni: Option<&str>,
        invalid_sni: bool,
        client_ip: IpAddr,
        captures: Option<&[String]>,
        depth: u8,
    ) -> Option<String> {
        let mut out = String::with_capacity(tpl.len());
        let bytes = tpl.as_bytes();
        let mut i = 0;

        while let Some(&b) = bytes.get(i) {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'$') {
                out.push('$');
                i += 2;
                continue;
            }
            if b != b'$' {
                let ch = tpl.get(i..)?.chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }

            let after_dollar = i + 1;
            let (var_name, next_i) = if bytes.get(after_dollar) == Some(&b'{') {
                let start = after_dollar + 1;
                let mut end = start;
                while let Some(&c) = bytes.get(end) {
                    if c == b'}' {
                        break;
                    }
                    end += 1;
                }
                if bytes.get(end) == Some(&b'}') {
                    (tpl.get(start..end).unwrap_or(""), end + 1)
                } else {
                    ("", after_dollar)
                }
            } else if let Some(&digit) = bytes.get(after_dollar)
                && digit.is_ascii_digit()
            {
                (
                    tpl.get(after_dollar..after_dollar + 1).unwrap_or(""),
                    after_dollar + 1,
                )
            } else {
                let start = after_dollar;
                let mut end = start;
                while let Some(&c) = bytes.get(end) {
                    if c.is_ascii_alphanumeric() || c == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                (tpl.get(start..end).unwrap_or(""), end)
            };

            if var_name.is_empty() {
                out.push('$');
                i = after_dollar;
                continue;
            }

            match var_name {
                "ssl_preread_server_name" => {
                    if invalid_sni {
                        return None;
                    }
                    out.push_str(valid_sni.unwrap_or(""));
                }
                "remote_addr" => out.push_str(&client_ip.to_string()),
                d if d.len() == 1 && d.as_bytes().first().is_some_and(u8::is_ascii_digit) => {
                    if let Ok(idx) = d.parse::<usize>()
                        && idx >= 1
                        && let Some(cap) = captures.and_then(|c| c.get(idx - 1))
                    {
                        if invalid_sni {
                            return None;
                        }
                        out.push_str(cap);
                    }
                }
                other => {
                    if let Some((val, _)) =
                        self.eval_stream_map(other, valid_sni, invalid_sni, client_ip, depth)
                    {
                        out.push_str(&val);
                    }
                }
            }
            i = next_i;
        }

        Some(out)
    }
}

fn normalize_sni_hostname(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_valid_sni_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
    })
}

/// Result of scanning leading TLS bytes for `ClientHello` SNI (`ssl_preread`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloSniScan {
    /// More bytes are needed from the socket to complete the `ClientHello` record(s).
    NeedMore,
    /// Complete `ClientHello` scanned; `Some(host)` if an SNI `host_name` was present.
    Complete(Option<String>),
    /// Stream does not start with a valid TLS `ClientHello` (plaintext or malformed).
    NotTls,
}

struct ByteReader<'a>(&'a [u8]);

impl<'a> ByteReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let head = self.0.get(..n)?;
        self.0 = self.0.get(n..)?;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        match *self.take(2)? {
            [a, b] => Some(u16::from_be_bytes([a, b])),
            _ => None,
        }
    }

    fn u24(&mut self) -> Option<usize> {
        match *self.take(3)? {
            [a, b, c] => Some((usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c)),
            _ => None,
        }
    }

    fn vec_u8(&mut self) -> Option<ByteReader<'a>> {
        let n = usize::from(self.u8()?);
        self.take(n).map(ByteReader)
    }

    fn vec_u16(&mut self) -> Option<ByteReader<'a>> {
        let n = usize::from(self.u16()?);
        self.take(n).map(ByteReader)
    }
}

/// Non-terminating TLS `ClientHello` SNI scanner for `ssl_preread`.
#[must_use]
pub fn scan_client_hello_sni(buf: &[u8]) -> ClientHelloSniScan {
    match scan_client_hello_cow(buf) {
        ClientHelloScanRef::NeedMore => ClientHelloSniScan::NeedMore,
        ClientHelloScanRef::Invalid => ClientHelloSniScan::NotTls,
        ClientHelloScanRef::Complete(msg) => match parse_sni_from_client_hello(&msg) {
            Some(sni) => ClientHelloSniScan::Complete(sni),
            None => ClientHelloSniScan::NotTls,
        },
    }
}

fn parse_sni_from_client_hello(msg: &[u8]) -> Option<Option<String>> {
    let mut r = ByteReader(msg);
    if r.u8()? != 0x01 {
        return None;
    }
    let body_len = r.u24()?;
    let mut body = ByteReader(r.take(body_len)?);
    let _legacy_version = body.u16()?;
    let _random = body.take(32)?;
    let _session_id = body.vec_u8()?;
    let _cipher_suites = body.vec_u16()?;
    let _compression = body.vec_u8()?;

    if body.0.is_empty() {
        return Some(None);
    }

    let mut exts = body.vec_u16()?;
    while !exts.0.is_empty() {
        let ext_type = exts.u16()?;
        let mut ext_data = exts.vec_u16()?;
        if ext_type == 0x0000 {
            let mut list = ext_data.vec_u16()?;
            while !list.0.is_empty() {
                let name_type = list.u8()?;
                let name_bytes = list.vec_u16()?.0;
                if name_type == 0x00 {
                    let host = std::str::from_utf8(name_bytes).ok()?;
                    let norm = normalize_sni_hostname(host);
                    if is_valid_sni_hostname(&norm) {
                        return Some(Some(norm));
                    }
                    return None;
                }
            }
            return Some(None);
        }
    }
    Some(None)
}

/// Encodes an outbound HAProxy PROXY protocol v1 ASCII header line (`PROXY TCP4/TCP6 ... \r\n`).
#[must_use]
pub fn encode_proxy_protocol_v1(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            s.ip(),
            d.ip(),
            s.port(),
            d.port()
        )
        .into_bytes(),
        (SocketAddr::V6(s), SocketAddr::V6(d)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            s.ip(),
            d.ip(),
            s.port(),
            d.port()
        )
        .into_bytes(),
        (SocketAddr::V4(s), SocketAddr::V6(d)) => {
            if let Some(d4) = d.ip().to_ipv4_mapped() {
                format!("PROXY TCP4 {} {} {} {}\r\n", s.ip(), d4, s.port(), d.port()).into_bytes()
            } else {
                b"PROXY UNKNOWN\r\n".to_vec()
            }
        }
        (SocketAddr::V6(s), SocketAddr::V4(d)) => {
            if let Some(s4) = s.ip().to_ipv4_mapped() {
                format!("PROXY TCP4 {} {} {} {}\r\n", s4, d.ip(), s.port(), d.port()).into_bytes()
            } else {
                b"PROXY UNKNOWN\r\n".to_vec()
            }
        }
    }
}

/// Encodes an outbound HAProxy PROXY protocol v2 binary header frame.
#[must_use]
pub fn encode_proxy_protocol_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(PP_V2_HEADER_LEN + 36);
    out.extend_from_slice(PP_V2_SIG);
    out.push(0x21); // version 2, PROXY command
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            out.push(0x11); // AF_INET | STREAM
            out.extend_from_slice(&12_u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            out.push(0x21); // AF_INET6 | STREAM
            out.extend_from_slice(&36_u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V4(s), SocketAddr::V6(d)) => {
            if let Some(d4) = d.ip().to_ipv4_mapped() {
                out.push(0x11);
                out.extend_from_slice(&12_u16.to_be_bytes());
                out.extend_from_slice(&s.ip().octets());
                out.extend_from_slice(&d4.octets());
                out.extend_from_slice(&s.port().to_be_bytes());
                out.extend_from_slice(&d.port().to_be_bytes());
            } else {
                out.push(0x00);
                out.extend_from_slice(&0_u16.to_be_bytes());
            }
        }
        (SocketAddr::V6(s), SocketAddr::V4(d)) => {
            if let Some(s4) = s.ip().to_ipv4_mapped() {
                out.push(0x11);
                out.extend_from_slice(&12_u16.to_be_bytes());
                out.extend_from_slice(&s4.octets());
                out.extend_from_slice(&d.ip().octets());
                out.extend_from_slice(&s.port().to_be_bytes());
                out.extend_from_slice(&d.port().to_be_bytes());
            } else {
                out.push(0x00);
                out.extend_from_slice(&0_u16.to_be_bytes());
            }
        }
    }
    out
}

#[derive(Debug)]
enum BoundListener {
    Tcp {
        server_idx: usize,
        listen: StreamListenConfig,
        listener: TcpListener,
        local_addr: SocketAddr,
    },
    #[cfg(unix)]
    Unix {
        server_idx: usize,
        listen: StreamListenConfig,
        listener: UnixListener,
        path: PathBuf,
    },
    Udp {
        server_idx: usize,
        listen: StreamListenConfig,
        socket: Arc<UdpSocket>,
        local_addr: SocketAddr,
    },
}

/// Pingora [`Service`] executing Layer-4 TCP, TLS-passthrough (`ssl_preread`), and UDP `stream {}` proxying.
pub struct StreamProxyService {
    name: String,
    snapshot: Arc<ArcSwap<CompiledStreamSnapshot>>,
    prebound: Vec<BoundListener>,
    conn_semaphore: Arc<Semaphore>,
    udp_session_semaphore: Arc<Semaphore>,
}

impl std::fmt::Debug for StreamProxyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamProxyService")
            .field("name", &self.name)
            .field("epoch", &self.snapshot.load().epoch)
            .finish()
    }
}

impl StreamProxyService {
    /// Creates a new [`StreamProxyService`] backed by an atomic [`ArcSwap<CompiledStreamSnapshot>`].
    #[must_use]
    pub fn new(snapshot: Arc<ArcSwap<CompiledStreamSnapshot>>) -> Self {
        let loaded = snapshot.load();
        let max_conns = loaded.max_connections.max(1);
        let max_udp = loaded.max_udp_sessions.max(1);
        Self {
            name: "Nginora Stream L4".to_owned(),
            snapshot,
            prebound: Vec::new(),
            conn_semaphore: Arc::new(Semaphore::new(max_conns)),
            udp_session_semaphore: Arc::new(Semaphore::new(max_udp)),
        }
    }

    /// Creates a [`StreamProxyService`] directly from a [`StreamConfig`].
    #[must_use]
    pub fn from_config(cfg: &StreamConfig) -> Self {
        let snap = Arc::new(ArcSwap::from_pointee(CompiledStreamSnapshot::compile(
            cfg, None,
        )));
        Self::new(snap)
    }

    /// Atomically hot-reloads the L4 stream configuration snapshot (Tier-1 reload).
    pub fn reload_snapshot(&self, next: Arc<CompiledStreamSnapshot>) {
        self.snapshot.store(next);
    }

    /// Returns a shared handle to the underlying `ArcSwap<CompiledStreamSnapshot>`.
    #[must_use]
    pub fn snapshot_handle(&self) -> &Arc<ArcSwap<CompiledStreamSnapshot>> {
        &self.snapshot
    }

    /// Pre-binds all configured TCP, Unix, and UDP listeners immediately (useful for port `0`
    /// discovery in tests or pre-startup validation).
    pub async fn bind_listeners(&mut self) -> io::Result<()> {
        if !self.prebound.is_empty() {
            return Ok(());
        }
        let snap = self.snapshot.load_full();
        let mut bound = Vec::new();
        for (server_idx, srv) in snap.servers.iter().enumerate() {
            for listen in &srv.listens {
                bound.push(bind_single_listener(server_idx, listen).await?);
            }
        }
        self.prebound = bound;
        Ok(())
    }

    /// Returns the local TCP/UDP `SocketAddr`s of pre-bound listeners.
    #[must_use]
    pub fn bound_socket_addrs(&self) -> Vec<(usize, bool, SocketAddr)> {
        self.prebound
            .iter()
            .filter_map(|b| match b {
                BoundListener::Tcp {
                    server_idx,
                    local_addr,
                    ..
                } => Some((*server_idx, false, *local_addr)),
                BoundListener::Udp {
                    server_idx,
                    local_addr,
                    ..
                } => Some((*server_idx, true, *local_addr)),
                #[cfg(unix)]
                BoundListener::Unix { .. } => None,
            })
            .collect()
    }
}

async fn bind_single_listener(
    server_idx: usize,
    listen: &StreamListenConfig,
) -> io::Result<BoundListener> {
    if let Some(unix_path) = listen.addr.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            if listen.udp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unix stream listeners cannot enable udp",
                ));
            }
            let path = PathBuf::from(unix_path);
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path)?;
            return Ok(BoundListener::Unix {
                server_idx,
                listen: listen.clone(),
                listener,
                path,
            });
        }
        #[cfg(not(unix))]
        {
            let _ = unix_path;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unix domain sockets are only supported on unix platforms",
            ));
        }
    }

    let addr: SocketAddr = listen.addr.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid stream listen address '{}': {e}", listen.addr),
        )
    })?;

    if listen.udp {
        let socket = UdpSocket::bind(addr).await?;
        let local_addr = socket.local_addr()?;
        Ok(BoundListener::Udp {
            server_idx,
            listen: listen.clone(),
            socket: Arc::new(socket),
            local_addr,
        })
    } else {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(BoundListener::Tcp {
            server_idx,
            listen: listen.clone(),
            listener,
            local_addr,
        })
    }
}

#[async_trait]
impl Service for StreamProxyService {
    async fn start_service(
        &mut self,
        #[cfg(unix)] _fds: Option<ListenFds>,
        mut shutdown: ShutdownWatch,
        _listeners_per_fd: usize,
    ) {
        if self.prebound.is_empty()
            && let Err(err) = self.bind_listeners().await
        {
            warn!(error = %err, "failed to bind stream listeners");
            return;
        }

        let listeners = std::mem::take(&mut self.prebound);
        let mut handles = Vec::with_capacity(listeners.len());

        for listener in listeners {
            let snap = Arc::clone(&self.snapshot);
            let sem = Arc::clone(&self.conn_semaphore);
            let udp_sem = Arc::clone(&self.udp_session_semaphore);
            let sd = shutdown.clone();
            let handle = match listener {
                BoundListener::Tcp {
                    server_idx,
                    listen,
                    listener,
                    local_addr,
                } => tokio::spawn(run_tcp_listener(
                    server_idx, listen, listener, local_addr, snap, sem, sd,
                )),
                #[cfg(unix)]
                BoundListener::Unix {
                    server_idx,
                    listen,
                    listener,
                    path,
                } => tokio::spawn(run_unix_listener(
                    server_idx, listen, listener, path, snap, sem, sd,
                )),
                BoundListener::Udp {
                    server_idx,
                    listen,
                    socket,
                    local_addr,
                } => tokio::spawn(run_udp_listener(
                    server_idx, listen, socket, local_addr, snap, udp_sem, sd,
                )),
            };
            handles.push(handle);
        }

        let _ = shutdown.changed().await;
        for handle in handles {
            let _ = handle.await;
        }
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        let snap = self.snapshot.load();
        let addrs: Vec<String> = snap
            .servers
            .iter()
            .flat_map(|s| s.listens.iter().map(|l| l.addr.clone()))
            .collect();
        (!addrs.is_empty()).then_some(addrs)
    }
}

async fn run_tcp_listener(
    server_idx: usize,
    listen: StreamListenConfig,
    listener: TcpListener,
    local_addr: SocketAddr,
    snapshot: Arc<ArcSwap<CompiledStreamSnapshot>>,
    semaphore: Arc<Semaphore>,
    mut shutdown: ShutdownWatch,
) {
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            accept_res = listener.accept() => {
                let (stream, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(listener = %local_addr, error = %err, "stream TCP accept failed");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    debug!(listener = %local_addr, peer = %peer_addr, "stream connection limit reached");
                    drop(stream);
                    continue;
                };
                let snap = snapshot.load_full();
                let listen_clone = listen.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_tcp_connection(
                        stream,
                        peer_addr,
                        local_addr,
                        server_idx,
                        listen_clone,
                        snap,
                        sd,
                    )
                    .await;
                });
            }
        }
    }
}

#[cfg(unix)]
async fn run_unix_listener(
    server_idx: usize,
    listen: StreamListenConfig,
    listener: UnixListener,
    path: PathBuf,
    snapshot: Arc<ArcSwap<CompiledStreamSnapshot>>,
    semaphore: Arc<Semaphore>,
    mut shutdown: ShutdownWatch,
) {
    let synthetic_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            accept_res = listener.accept() => {
                let (stream, _addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(path = %path.display(), error = %err, "stream Unix accept failed");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let snap = snapshot.load_full();
                let listen_clone = listen.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_stream_io(
                        stream,
                        synthetic_addr,
                        synthetic_addr,
                        server_idx,
                        listen_clone,
                        snap,
                        sd,
                    )
                    .await;
                });
            }
        }
    }
}

async fn handle_tcp_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    server_idx: usize,
    listen: StreamListenConfig,
    snapshot: Arc<CompiledStreamSnapshot>,
    shutdown: ShutdownWatch,
) {
    let _ = stream.set_nodelay(true);
    handle_stream_io(
        stream, peer_addr, local_addr, server_idx, listen, snapshot, shutdown,
    )
    .await;
}

async fn handle_stream_io<S>(
    mut client_stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    server_idx: usize,
    listen: StreamListenConfig,
    snapshot: Arc<CompiledStreamSnapshot>,
    shutdown: ShutdownWatch,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some(srv) = snapshot.find_server_for_listener(&listen.addr, listen.udp, server_idx) else {
        return;
    };

    let mut effective_peer = peer_addr;
    let mut pending_prefix = Vec::new();

    if listen.proxy_protocol {
        match consume_inbound_proxy_protocol(&mut client_stream, srv.proxy_connect_timeout).await {
            Ok((pp_addr, leftover)) => {
                if let Some(addr) = pp_addr {
                    effective_peer = addr;
                }
                pending_prefix = leftover;
            }
            Err(err) => {
                debug!(peer = %peer_addr, error = %err, "stream inbound PROXY protocol rejected");
                return;
            }
        }
    }

    if !is_client_ip_allowed(&srv.access_rules, effective_peer.ip()) {
        debug!(peer = %effective_peer, "stream connection denied by access rules");
        return;
    }

    let ssl_preread = srv.ssl_preread || listen.ssl_preread;
    let mut sni: Option<String> = None;
    if ssl_preread {
        match peek_ssl_preread_prefix(
            &mut client_stream,
            &mut pending_prefix,
            srv.proxy_connect_timeout,
        )
        .await
        {
            Ok(found_sni) => sni = found_sni,
            Err(err) => {
                debug!(peer = %effective_peer, error = %err, "stream ssl_preread peek failed");
                return;
            }
        }
    }

    let Some(proxy_pass) = srv.proxy_pass.as_deref() else {
        return;
    };
    let Some((target, is_dynamic)) =
        snapshot.resolve_target_with_origin(proxy_pass, sni.as_deref(), effective_peer.ip())
    else {
        debug!(peer = %effective_peer, sni = ?sni, "stream proxy_pass target resolved to empty");
        return;
    };

    let connected = connect_stream_upstream(
        &snapshot,
        &target,
        is_dynamic,
        effective_peer.ip(),
        sni.as_deref(),
        srv.proxy_connect_timeout,
    )
    .await;

    let (mut upstream, _conn_guard) = match connected {
        Ok(pair) => pair,
        Err(err) => {
            debug!(peer = %effective_peer, target = %target, error = %err, "stream upstream connect failed");
            return;
        }
    };

    if srv.proxy_protocol {
        let header = encode_proxy_protocol_v1(effective_peer, local_addr);
        if let Err(err) =
            write_all_with_timeout(&mut upstream, &header, srv.proxy_connect_timeout).await
        {
            debug!(target = %target, error = %err, "failed writing outbound PROXY protocol header");
            return;
        }
    }

    if !pending_prefix.is_empty()
        && let Err(err) =
            write_all_with_timeout(&mut upstream, &pending_prefix, srv.proxy_connect_timeout).await
    {
        debug!(target = %target, error = %err, "failed writing peeked prefix upstream");
        return;
    }

    relay_bidirectional_with_idle_timeout(client_stream, upstream, srv.proxy_timeout, shutdown)
        .await;
}

async fn consume_inbound_proxy_protocol<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> io::Result<(Option<SocketAddr>, Vec<u8>)> {
    let mut buf = vec![0_u8; MAX_INBOUND_PP_BYTES];
    let mut filled = 0_usize;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if filled > 0
            && let Some(slice) = buf.get(..filled)
        {
            match scan_proxy_protocol(slice) {
                ProxyProtocolScan::NeedMore => {}
                ProxyProtocolScan::Invalid(msg) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
                ProxyProtocolScan::Complete { header_len, meta } => {
                    let leftover = buf.get(header_len..filled).unwrap_or(&[]).to_vec();
                    return Ok((meta.map(|m| m.client_addr), leftover));
                }
            }
        }

        if filled >= buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inbound PROXY protocol header exceeded buffer limit",
            ));
        }

        let Some(dst) = buf.get_mut(filled..) else {
            return Err(io::Error::other("buffer bounds error"));
        };
        let n = tokio::time::timeout_at(deadline, stream.read(dst))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "PROXY protocol read timeout")
            })??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading inbound PROXY protocol header",
            ));
        }
        filled = filled.saturating_add(n);
    }
}

async fn peek_ssl_preread_prefix<S: AsyncRead + Unpin>(
    stream: &mut S,
    prefix: &mut Vec<u8>,
    timeout: Duration,
) -> io::Result<Option<String>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut scratch = [0_u8; 4096];

    loop {
        if !prefix.is_empty() {
            match scan_client_hello_sni(prefix) {
                ClientHelloSniScan::Complete(sni) => return Ok(sni),
                ClientHelloSniScan::NotTls => return Ok(None),
                ClientHelloSniScan::NeedMore => {}
            }
        }

        if prefix.len() >= MAX_CLIENT_HELLO_BYTES {
            return Ok(None);
        }

        let remaining_cap = MAX_CLIENT_HELLO_BYTES.saturating_sub(prefix.len());
        let read_cap = remaining_cap.min(scratch.len());
        let Some(dst) = scratch.get_mut(..read_cap) else {
            return Ok(None);
        };
        let n = tokio::time::timeout_at(deadline, stream.read(dst))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ssl_preread read timeout"))??;
        if n == 0 {
            return Ok(None);
        }
        if let Some(read_bytes) = dst.get(..n) {
            prefix.extend_from_slice(read_bytes);
        }
    }
}

enum UpstreamIo {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn write_all_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(timeout, writer.write_all(data))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream write timeout"))?
}

fn build_hash_key_bytes(lb: &LbAlgorithm, client_ip: IpAddr, sni: Option<&str>) -> Option<Vec<u8>> {
    let LbAlgorithm::Hash { key, .. } = lb else {
        return None;
    };
    let sni_val = sni.unwrap_or("");
    let ip_val = client_ip.to_string();
    let expanded = key
        .replace("$ssl_preread_server_name", sni_val)
        .replace("$remote_addr", &ip_val);
    Some(expanded.into_bytes())
}

async fn connect_stream_upstream(
    snapshot: &CompiledStreamSnapshot,
    target: &str,
    is_dynamic: bool,
    client_ip: IpAddr,
    sni: Option<&str>,
    connect_timeout: Duration,
) -> io::Result<(UpstreamIo, Option<ActiveConnGuard>)> {
    if let Some(pool) = snapshot.upstreams.get(target) {
        let hash_bytes = build_hash_key_bytes(&pool.algorithm, client_ip, sni);
        let max_attempts = pool.all_peers().len().max(1);
        let mut attempted = Vec::new();
        let mut last_err = None;

        for _ in 0..max_attempts {
            let input = PeerSelectInput {
                client_ip: Some(client_ip),
                hash_key: hash_bytes.as_deref(),
                attempted_addrs: &attempted,
            };
            let Some(guard) = pool.select_peer(&input) else {
                break;
            };
            let peer = Arc::clone(guard.peer());
            attempted.push(peer.addr_str.clone());

            match connect_pingora_socket_addr(
                peer.socket_addr.as_ref(),
                &peer.addr_str,
                false,
                &[],
                connect_timeout,
            )
            .await
            {
                Ok(io_stream) => {
                    peer.record_passive_success();
                    return Ok((io_stream, Some(guard)));
                }
                Err(err) => {
                    peer.record_passive_failure();
                    last_err = Some(err);
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("no healthy upstream peers available in '{target}'"),
            )
        }));
    }

    if is_dynamic && target.trim().starts_with("unix:") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "dynamic proxy_pass to unix domain socket is forbidden",
        ));
    }
    let (parsed, _) = parse_peer_socket_addr(target);
    let io_stream = connect_pingora_socket_addr(
        parsed.as_ref(),
        target,
        is_dynamic,
        &snapshot.upstream_deny_cidrs,
        connect_timeout,
    )
    .await?;
    Ok((io_stream, None))
}

async fn connect_pingora_socket_addr(
    addr: Option<&PingoraSocketAddr>,
    raw_addr: &str,
    is_dynamic: bool,
    deny_cidrs: &[IpNet],
    connect_timeout: Duration,
) -> io::Result<UpstreamIo> {
    match addr {
        Some(PingoraSocketAddr::Inet(sa)) => {
            if is_dynamic {
                check_ssrf_cidrs(raw_addr, canonicalize_ssrf_ip(sa.ip()), deny_cidrs)
                    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
            }
            let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(*sa))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "upstream connect timeout")
                })??;
            let _ = stream.set_nodelay(true);
            Ok(UpstreamIo::Tcp(stream))
        }
        #[cfg(unix)]
        Some(PingoraSocketAddr::Unix(unix_path)) => {
            if is_dynamic {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "dynamic proxy_pass to unix domain socket is forbidden",
                ));
            }
            let path = unix_path.as_pathname().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "unnamed unix socket")
            })?;
            let stream = tokio::time::timeout(connect_timeout, UnixStream::connect(path))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "upstream connect timeout")
                })??;
            Ok(UpstreamIo::Unix(stream))
        }
        #[cfg(not(unix))]
        Some(PingoraSocketAddr::Unix(_)) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unix domain sockets are unsupported on this platform",
        )),
        None => {
            let resolved: Vec<SocketAddr> =
                tokio::time::timeout(connect_timeout, tokio::net::lookup_host(raw_addr))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream DNS timeout"))??
                    .collect();
            let Some(&first) = resolved.first() else {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("upstream address '{raw_addr}' resolved to no addresses"),
                ));
            };
            if is_dynamic {
                for sa in &resolved {
                    check_ssrf_cidrs(raw_addr, canonicalize_ssrf_ip(sa.ip()), deny_cidrs).map_err(
                        |e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()),
                    )?;
                }
            }
            let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(first))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "upstream connect timeout")
                })??;
            let _ = stream.set_nodelay(true);
            Ok(UpstreamIo::Tcp(stream))
        }
    }
}

struct ActivityTrackedStream<S> {
    inner: S,
    origin: Instant,
    last_active_ms: Arc<AtomicU64>,
}

impl<S> ActivityTrackedStream<S> {
    fn new(inner: S, origin: Instant, last_active_ms: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            origin,
            last_active_ms,
        }
    }

    fn touch(&self) {
        self.last_active_ms
            .store(monotonic_ms(self.origin), Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.touch();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn relay_bidirectional_with_idle_timeout<C, U>(
    client: C,
    upstream: U,
    idle_timeout: Duration,
    mut shutdown: ShutdownWatch,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let origin = Instant::now();
    let last_active_ms = Arc::new(AtomicU64::new(0));
    let mut tracked_client =
        ActivityTrackedStream::new(client, origin, Arc::clone(&last_active_ms));
    let mut tracked_upstream =
        ActivityTrackedStream::new(upstream, origin, Arc::clone(&last_active_ms));

    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let watchdog = async {
        loop {
            let last = last_active_ms.load(Ordering::Relaxed);
            let now = monotonic_ms(origin);
            let elapsed = now.saturating_sub(last);
            if elapsed >= idle_ms {
                break;
            }
            let sleep_ms = idle_ms.saturating_sub(elapsed).max(1);
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        }
    };

    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut tracked_client, &mut tracked_upstream) => {}
        () = watchdog => {
            debug!(idle_ms, "stream session closed due to proxy_timeout inactivity");
        }
        _ = shutdown.changed() => {}
    }
}

static NEXT_UDP_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn is_trusted_udp_proxy_peer(peer_ip: IpAddr, trusted_cidrs: &[IpNet]) -> bool {
    let canon = canonicalize_ssrf_ip(peer_ip);
    if canon.is_loopback() {
        return true;
    }
    trusted_cidrs
        .iter()
        .any(|net| net.contains(&canon) || net.contains(&peer_ip))
}

struct UdpNatEntry {
    session_id: u64,
    upstream_socket: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    abort_notify: Arc<Notify>,
    _conn_guard: Option<ActiveConnGuard>,
    _permit: OwnedSemaphorePermit,
}

async fn run_udp_listener(
    server_idx: usize,
    listen: StreamListenConfig,
    listener_sock: Arc<UdpSocket>,
    local_addr: SocketAddr,
    snapshot: Arc<ArcSwap<CompiledStreamSnapshot>>,
    semaphore: Arc<Semaphore>,
    mut shutdown: ShutdownWatch,
) {
    let origin = Instant::now();
    let nat_table: Arc<AsyncMutex<AHashMap<(SocketAddr, SocketAddr), UdpNatEntry>>> =
        Arc::new(AsyncMutex::new(AHashMap::new()));

    let initial_snap = snapshot.load_full();
    let initial_timeout = initial_snap
        .find_server_for_listener(&listen.addr, true, server_idx)
        .map_or(DEFAULT_STREAM_PROXY_TIMEOUT, |s| s.proxy_timeout);
    let reaper_interval =
        (initial_timeout / 4).clamp(MIN_UDP_REAPER_INTERVAL, MAX_UDP_REAPER_INTERVAL);

    let reaper_table = Arc::clone(&nat_table);
    let reaper_snap = Arc::clone(&snapshot);
    let reaper_listen_addr = listen.addr.clone();
    let mut reaper_sd = shutdown.clone();
    let reaper_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(reaper_interval);
        loop {
            tokio::select! {
                _ = reaper_sd.changed() => break,
                _ = ticker.tick() => {
                    let snap = reaper_snap.load_full();
                    let timeout_ms = snap
                        .find_server_for_listener(&reaper_listen_addr, true, server_idx)
                        .map_or(DEFAULT_STREAM_PROXY_TIMEOUT, |s| s.proxy_timeout)
                        .as_millis();
                    let timeout_ms = u64::try_from(timeout_ms).unwrap_or(u64::MAX).max(1);
                    let now = monotonic_ms(origin);
                    let mut guard = reaper_table.lock().await;
                    guard.retain(|_, entry| {
                        let last = entry.last_active_ms.load(Ordering::Relaxed);
                        let keep = now.saturating_sub(last) < timeout_ms;
                        if !keep {
                            entry.abort_notify.notify_one();
                        }
                        keep
                    });
                }
            }
        }
    });

    let mut recv_buf = vec![0_u8; MAX_UDP_DATAGRAM_BYTES];
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            recv_res = listener_sock.recv_from(&mut recv_buf) => {
                let (len, socket_peer_addr) = match recv_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(listener = %local_addr, error = %err, "stream UDP recv_from failed");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                };
                let Some(mut payload) = recv_buf.get(..len) else {
                    continue;
                };
                let socket_peer_ip = socket_peer_addr.ip();
                let mut client_addr = socket_peer_addr;

                let snap = snapshot.load_full();
                let Some(srv) = snap.find_server_for_listener(&listen.addr, true, server_idx)
                else {
                    continue;
                };

                if listen.proxy_protocol {
                    if !is_trusted_udp_proxy_peer(socket_peer_ip, &snap.trusted_proxy_cidrs) {
                        debug!(peer = %socket_peer_ip, "untrusted UDP PROXY protocol peer rejected");
                        continue;
                    }
                    match scan_proxy_protocol(payload) {
                        ProxyProtocolScan::Complete { header_len, meta } => {
                            if let Some(pp) = meta {
                                client_addr = pp.client_addr;
                            }
                            payload = payload.get(header_len..).unwrap_or(&[]);
                        }
                        ProxyProtocolScan::NeedMore | ProxyProtocolScan::Invalid(_) => {
                            continue;
                        }
                    }
                }

                if !is_client_ip_allowed(&srv.access_rules, client_addr.ip()) {
                    continue;
                }

                let nat_key = (socket_peer_addr, client_addr);
                let existing_sock = {
                    let guard = nat_table.lock().await;
                    guard.get(&nat_key).map(|e| {
                        e.last_active_ms.store(monotonic_ms(origin), Ordering::Relaxed);
                        Arc::clone(&e.upstream_socket)
                    })
                };

                if let Some(up_sock) = existing_sock {
                    let _ = up_sock.send(payload).await;
                    continue;
                }

                let Some(proxy_pass) = srv.proxy_pass.as_deref() else {
                    continue;
                };
                let Some((target, is_dynamic)) =
                    snap.resolve_target_with_origin(proxy_pass, None, client_addr.ip())
                else {
                    continue;
                };

                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    continue;
                };

                let (up_addr, conn_guard) = match resolve_udp_target(&snap, &target, is_dynamic, client_addr.ip()).await {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(target = %target, error = %err, "failed resolving UDP upstream target");
                        continue;
                    }
                };

                let bind_addr: SocketAddr = match up_addr {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let Ok(up_sock) = UdpSocket::bind(bind_addr).await else {
                    continue;
                };
                if up_sock.connect(up_addr).await.is_err() {
                    continue;
                }
                let up_sock = Arc::new(up_sock);
                let last_active_ms = Arc::new(AtomicU64::new(monotonic_ms(origin)));
                let abort_notify = Arc::new(Notify::new());
                let session_id = NEXT_UDP_SESSION_ID.fetch_add(1, Ordering::Relaxed);

                {
                    let mut guard = nat_table.lock().await;
                    if guard.len() >= snap.max_udp_sessions
                        && let Some(oldest_key) = guard
                            .iter()
                            .min_by_key(|(_, v)| v.last_active_ms.load(Ordering::Relaxed))
                            .map(|(k, _)| *k)
                        && let Some(evicted) = guard.remove(&oldest_key)
                    {
                        evicted.abort_notify.notify_one();
                    }
                    if let Some(replaced) = guard.insert(
                        nat_key,
                        UdpNatEntry {
                            session_id,
                            upstream_socket: Arc::clone(&up_sock),
                            last_active_ms: Arc::clone(&last_active_ms),
                            abort_notify: Arc::clone(&abort_notify),
                            _conn_guard: conn_guard,
                            _permit: permit,
                        },
                    ) {
                        replaced.abort_notify.notify_one();
                    }
                }

                let _ = up_sock.send(payload).await;

                let relay_listener = Arc::clone(&listener_sock);
                let relay_up = Arc::clone(&up_sock);
                let relay_table = Arc::clone(&nat_table);
                let relay_last = Arc::clone(&last_active_ms);
                let relay_abort = Arc::clone(&abort_notify);
                let idle_timeout = srv.proxy_timeout;
                let mut relay_sd = shutdown.clone();
                tokio::spawn(async move {
                    let mut reply_buf = vec![0_u8; MAX_UDP_DATAGRAM_BYTES];
                    loop {
                        tokio::select! {
                            _ = relay_sd.changed() => break,
                            _ = relay_abort.notified() => break,
                            res = tokio::time::timeout(idle_timeout, relay_up.recv(&mut reply_buf)) => {
                                match res {
                                    Ok(Ok(n)) => {
                                        relay_last.store(monotonic_ms(origin), Ordering::Relaxed);
                                        if let Some(slice) = reply_buf.get(..n)
                                            && relay_listener.send_to(slice, socket_peer_addr).await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Ok(Err(_)) | Err(_) => break,
                                }
                            }
                        }
                    }
                    let mut guard = relay_table.lock().await;
                    if guard.get(&nat_key).is_some_and(|e| e.session_id == session_id) {
                        guard.remove(&nat_key);
                    }
                });
            }
        }
    }

    {
        let mut guard = nat_table.lock().await;
        for (_, entry) in guard.drain() {
            entry.abort_notify.notify_one();
        }
    }
    let _ = reaper_handle.await;
}

async fn resolve_udp_target(
    snapshot: &CompiledStreamSnapshot,
    target: &str,
    is_dynamic: bool,
    client_ip: IpAddr,
) -> io::Result<(SocketAddr, Option<ActiveConnGuard>)> {
    if let Some(pool) = snapshot.upstreams.get(target) {
        let hash_bytes = build_hash_key_bytes(&pool.algorithm, client_ip, None);
        let input = PeerSelectInput {
            client_ip: Some(client_ip),
            hash_key: hash_bytes.as_deref(),
            attempted_addrs: &[],
        };
        if let Some(guard) = pool.select_peer(&input)
            && let Some(inet) = guard.peer().inet_addr
        {
            return Ok((inet, Some(guard)));
        }
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("no healthy UDP peers available in '{target}'"),
        ));
    }

    if is_dynamic && target.trim().starts_with("unix:") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "dynamic UDP proxy_pass to unix socket is forbidden",
        ));
    }

    if let Ok(sa) = target.parse::<SocketAddr>() {
        if is_dynamic {
            check_ssrf_cidrs(
                target,
                canonicalize_ssrf_ip(sa.ip()),
                &snapshot.upstream_deny_cidrs,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        }
        return Ok((sa, None));
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host(target).await?.collect();
    let Some(&first) = resolved.first() else {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("UDP target '{target}' resolved to no addresses"),
        ));
    };
    if is_dynamic {
        for sa in &resolved {
            check_ssrf_cidrs(
                target,
                canonicalize_ssrf_ip(sa.ip()),
                &snapshot.upstream_deny_cidrs,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        }
    }
    Ok((first, None))
}

/// Builds a [`CompiledStreamSnapshot`] keyed by upstream names from a `BTreeMap` helper (used in tests/adapters).
#[must_use]
pub fn compile_stream_snapshot_from_upstreams(
    upstreams: BTreeMap<String, nginora_config::UpstreamConfig>,
    servers: Vec<StreamServerConfig>,
) -> CompiledStreamSnapshot {
    let cfg = StreamConfig {
        upstreams,
        maps: Vec::new(),
        servers,
    };
    CompiledStreamSnapshot::compile(&cfg, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nginora_config::{DurationSpec, UpstreamConfig, UpstreamServerConfig};
    use tokio::sync::watch;

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    fn build_tls_client_hello_with_sni(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let name_entry_len = 1 + 2 + sni_bytes.len();
        let sni_list_len = name_entry_len;
        let sni_ext_payload_len = 2 + sni_list_len;
        let exts_len = 2 + 2 + sni_ext_payload_len;

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        hello_body.extend_from_slice(&[0xAA; 32]); // random
        hello_body.push(0); // session_id len
        hello_body.extend_from_slice(&2_u16.to_be_bytes()); // cipher suites len
        hello_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hello_body.push(1); // compression methods len
        hello_body.push(0); // null compression
        hello_body.extend_from_slice(&(exts_len as u16).to_be_bytes());
        hello_body.extend_from_slice(&0x0000_u16.to_be_bytes()); // server_name ext
        hello_body.extend_from_slice(&(sni_ext_payload_len as u16).to_be_bytes());
        hello_body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        hello_body.push(0x00); // host_name
        hello_body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(sni_bytes);

        let body_len = hello_body.len();
        let mut handshake = Vec::with_capacity(4 + body_len);
        handshake.push(0x01); // client_hello
        handshake.push(((body_len >> 16) & 0xff) as u8);
        handshake.push(((body_len >> 8) & 0xff) as u8);
        handshake.push((body_len & 0xff) as u8);
        handshake.extend_from_slice(&hello_body);

        let mut record = Vec::with_capacity(5 + handshake.len());
        record.push(0x16); // handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record header
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[tokio::test]
    async fn l4_tcp_proxy_round_robin_and_outbound_proxy_protocol() -> TestResult {
        let up1 = TcpListener::bind("127.0.0.1:0").await?;
        let up1_addr = up1.local_addr()?;
        let up2 = TcpListener::bind("127.0.0.1:0").await?;
        let up2_addr = up2.local_addr()?;

        let spawn_echo = |listener: TcpListener, tag: &'static str| {
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0_u8; 512];
                        if let Ok(n) = sock.read(&mut buf).await
                            && let Some(slice) = buf.get(..n)
                        {
                            let mut resp = tag.as_bytes().to_vec();
                            resp.extend_from_slice(slice);
                            let _ = sock.write_all(&resp).await;
                        }
                    });
                }
            })
        };
        let _u1 = spawn_echo(up1, "UP1|");
        let _u2 = spawn_echo(up2, "UP2|");

        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "tcp_pool".to_owned(),
            UpstreamConfig {
                name: "tcp_pool".to_owned(),
                lb: LbAlgorithm::WeightedRoundRobin,
                servers: vec![
                    UpstreamServerConfig {
                        addr: up1_addr.to_string(),
                        ..UpstreamServerConfig::default()
                    },
                    UpstreamServerConfig {
                        addr: up2_addr.to_string(),
                        ..UpstreamServerConfig::default()
                    },
                ],
                ..UpstreamConfig::default()
            },
        );

        let servers = vec![StreamServerConfig {
            listens: vec![StreamListenConfig {
                addr: "127.0.0.1:0".to_owned(),
                ..StreamListenConfig::default()
            }],
            proxy_pass: Some("tcp_pool".to_owned()),
            proxy_protocol: true,
            proxy_connect_timeout: Some(DurationSpec::from_secs(2)),
            proxy_timeout: Some(DurationSpec::from_secs(5)),
            ..StreamServerConfig::default()
        }];

        let snap = Arc::new(ArcSwap::from_pointee(
            compile_stream_snapshot_from_upstreams(upstreams, servers),
        ));
        let mut svc = StreamProxyService::new(snap);
        svc.bind_listeners().await?;
        let bound = svc.bound_socket_addrs();
        let listen_addr = bound
            .first()
            .map(|(_, _, addr)| *addr)
            .ok_or("missing bound tcp listener")?;

        let (sd_tx, sd_rx) = watch::channel(false);
        let svc_handle = tokio::spawn(async move {
            svc.start_service(
                #[cfg(unix)]
                None,
                sd_rx,
                1,
            )
            .await;
        });

        let mut responses = Vec::new();
        for payload in [b"hello-one".as_slice(), b"hello-two".as_slice()] {
            let mut client = TcpStream::connect(listen_addr).await?;
            client.write_all(payload).await?;
            client.shutdown().await?;
            let mut out = Vec::new();
            client.read_to_end(&mut out).await?;
            responses.push(String::from_utf8_lossy(&out).into_owned());
        }

        let _ = sd_tx.send(true);
        let _ = svc_handle.await;

        let first = responses.first().ok_or("missing first response")?;
        let second = responses.get(1).ok_or("missing second response")?;
        assert!(first.contains("PROXY TCP4 127.0.0.1"));
        assert!(first.ends_with("hello-one"));
        assert!(second.contains("PROXY TCP4 127.0.0.1"));
        assert!(second.ends_with("hello-two"));
        assert!(
            (first.starts_with("UP1|") && second.starts_with("UP2|"))
                || (first.starts_with("UP2|") && second.starts_with("UP1|"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn l4_udp_proxy_nat_roundtrip() -> TestResult {
        let up_udp = UdpSocket::bind("127.0.0.1:0").await?;
        let up_addr = up_udp.local_addr()?;

        let echo_task = tokio::spawn(async move {
            let mut buf = [0_u8; 256];
            while let Ok((n, peer)) = up_udp.recv_from(&mut buf).await {
                if let Some(slice) = buf.get(..n) {
                    let mut reply = b"UDP_ACK:".to_vec();
                    reply.extend_from_slice(slice);
                    let _ = up_udp.send_to(&reply, peer).await;
                }
            }
        });

        let servers = vec![StreamServerConfig {
            listens: vec![StreamListenConfig {
                addr: "127.0.0.1:0".to_owned(),
                udp: true,
                ..StreamListenConfig::default()
            }],
            proxy_pass: Some(up_addr.to_string()),
            proxy_timeout: Some(DurationSpec::from_millis(500)),
            ..StreamServerConfig::default()
        }];

        let snap = Arc::new(ArcSwap::from_pointee(CompiledStreamSnapshot::compile(
            &StreamConfig {
                upstreams: BTreeMap::new(),
                maps: Vec::new(),
                servers,
            },
            None,
        )));
        let mut svc = StreamProxyService::new(snap);
        svc.bind_listeners().await?;
        let listen_addr = svc
            .bound_socket_addrs()
            .first()
            .map(|(_, is_udp, addr)| {
                assert!(*is_udp);
                *addr
            })
            .ok_or("missing bound udp listener")?;

        let (sd_tx, sd_rx) = watch::channel(false);
        let svc_handle = tokio::spawn(async move {
            svc.start_service(
                #[cfg(unix)]
                None,
                sd_rx,
                1,
            )
            .await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await?;
        client.send_to(b"ping-udp-1", listen_addr).await?;
        let mut buf = [0_u8; 256];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await??;
        assert_eq!(buf.get(..n), Some(b"UDP_ACK:ping-udp-1".as_slice()));

        client.send_to(b"ping-udp-2", listen_addr).await?;
        let (n2, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await??;
        assert_eq!(buf.get(..n2), Some(b"UDP_ACK:ping-udp-2".as_slice()));

        let _ = sd_tx.send(true);
        let _ = svc_handle.await;
        echo_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn l4_ssl_preread_routes_by_sni_without_terminating_tls() -> TestResult {
        let backend_a = TcpListener::bind("127.0.0.1:0").await?;
        let backend_a_addr = backend_a.local_addr()?;
        let backend_b = TcpListener::bind("127.0.0.1:0").await?;
        let backend_b_addr = backend_b.local_addr()?;

        let expected_hello_a = build_tls_client_hello_with_sni("a.example.test");
        let expected_hello_b = build_tls_client_hello_with_sni("b.example.test");

        let spawn_raw_tls_backend = |listener: TcpListener, name: &'static str| {
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut received = Vec::new();
                        let mut buf = [0_u8; 1024];
                        if let Ok(n) = sock.read(&mut buf).await
                            && let Some(slice) = buf.get(..n)
                        {
                            received.extend_from_slice(slice);
                        }
                        let mut resp = name.as_bytes().to_vec();
                        resp.push(b'|');
                        resp.extend_from_slice(&received);
                        let _ = sock.write_all(&resp).await;
                    });
                }
            })
        };
        let _ba = spawn_raw_tls_backend(backend_a, "BACKEND_A");
        let _bb = spawn_raw_tls_backend(backend_b, "BACKEND_B");

        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "up_a".to_owned(),
            UpstreamConfig {
                name: "up_a".to_owned(),
                servers: vec![UpstreamServerConfig {
                    addr: backend_a_addr.to_string(),
                    ..UpstreamServerConfig::default()
                }],
                ..UpstreamConfig::default()
            },
        );
        upstreams.insert(
            "up_b".to_owned(),
            UpstreamConfig {
                name: "up_b".to_owned(),
                servers: vec![UpstreamServerConfig {
                    addr: backend_b_addr.to_string(),
                    ..UpstreamServerConfig::default()
                }],
                ..UpstreamConfig::default()
            },
        );

        let servers = vec![StreamServerConfig {
            listens: vec![StreamListenConfig {
                addr: "127.0.0.1:0".to_owned(),
                ssl_preread: true,
                ..StreamListenConfig::default()
            }],
            proxy_pass: Some("$ssl_preread_server_name".to_owned()),
            ssl_preread: true,
            proxy_connect_timeout: Some(DurationSpec::from_secs(2)),
            proxy_timeout: Some(DurationSpec::from_secs(5)),
            ..StreamServerConfig::default()
        }];

        let compiled = compile_stream_snapshot_from_upstreams(upstreams, servers)
            .with_sni_route("a.example.test", "up_a")
            .with_sni_route("b.example.test", "up_b");

        let snap = Arc::new(ArcSwap::from_pointee(compiled));
        let mut svc = StreamProxyService::new(snap);
        svc.bind_listeners().await?;
        let listen_addr = svc
            .bound_socket_addrs()
            .first()
            .map(|(_, _, addr)| *addr)
            .ok_or("missing bound ssl_preread listener")?;

        let (sd_tx, sd_rx) = watch::channel(false);
        let svc_handle = tokio::spawn(async move {
            svc.start_service(
                #[cfg(unix)]
                None,
                sd_rx,
                1,
            )
            .await;
        });

        // Client A: raw TLS ClientHello bytes must arrive verbatim at BACKEND_A
        let mut client_a = TcpStream::connect(listen_addr).await?;
        client_a.write_all(&expected_hello_a).await?;
        client_a.shutdown().await?;
        let mut resp_a = Vec::new();
        client_a.read_to_end(&mut resp_a).await?;
        assert!(resp_a.starts_with(b"BACKEND_A|"));
        assert_eq!(
            resp_a.get(b"BACKEND_A|".len()..),
            Some(expected_hello_a.as_slice())
        );

        // Client B: raw TLS ClientHello bytes must arrive verbatim at BACKEND_B
        let mut client_b = TcpStream::connect(listen_addr).await?;
        client_b.write_all(&expected_hello_b).await?;
        client_b.shutdown().await?;
        let mut resp_b = Vec::new();
        client_b.read_to_end(&mut resp_b).await?;
        assert!(resp_b.starts_with(b"BACKEND_B|"));
        assert_eq!(
            resp_b.get(b"BACKEND_B|".len()..),
            Some(expected_hello_b.as_slice())
        );

        let _ = sd_tx.send(true);
        let _ = svc_handle.await;
        Ok(())
    }

    #[tokio::test]
    async fn l4_inbound_proxy_protocol_plus_ssl_preread_and_hot_reload() -> TestResult {
        let backend_a = TcpListener::bind("127.0.0.1:0").await?;
        let backend_a_addr = backend_a.local_addr()?;
        let backend_b = TcpListener::bind("127.0.0.1:0").await?;
        let backend_b_addr = backend_b.local_addr()?;

        let spawn_echo = |listener: TcpListener, tag: &'static str| {
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut received = Vec::new();
                        let mut buf = [0_u8; 1024];
                        if let Ok(n) = sock.read(&mut buf).await
                            && let Some(slice) = buf.get(..n)
                        {
                            received.extend_from_slice(slice);
                        }
                        let mut out = tag.as_bytes().to_vec();
                        out.extend_from_slice(&received);
                        let _ = sock.write_all(&out).await;
                    });
                }
            })
        };
        let _ba = spawn_echo(backend_a, "A|");
        let _bb = spawn_echo(backend_b, "B|");

        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "up_a".to_owned(),
            UpstreamConfig {
                name: "up_a".to_owned(),
                lb: LbAlgorithm::Hash {
                    key: "$ssl_preread_server_name".to_owned(),
                    consistent: true,
                },
                servers: vec![UpstreamServerConfig {
                    addr: backend_a_addr.to_string(),
                    ..UpstreamServerConfig::default()
                }],
                ..UpstreamConfig::default()
            },
        );
        upstreams.insert(
            "up_b".to_owned(),
            UpstreamConfig {
                name: "up_b".to_owned(),
                servers: vec![UpstreamServerConfig {
                    addr: backend_b_addr.to_string(),
                    ..UpstreamServerConfig::default()
                }],
                ..UpstreamConfig::default()
            },
        );

        let servers = vec![StreamServerConfig {
            listens: vec![StreamListenConfig {
                addr: "127.0.0.1:0".to_owned(),
                proxy_protocol: true,
                ssl_preread: true,
                ..StreamListenConfig::default()
            }],
            proxy_pass: Some("$ssl_preread_server_name".to_owned()),
            ssl_preread: true,
            proxy_connect_timeout: Some(DurationSpec::from_secs(2)),
            proxy_timeout: Some(DurationSpec::from_secs(5)),
            ..StreamServerConfig::default()
        }];

        let snap_v1 = compile_stream_snapshot_from_upstreams(upstreams.clone(), servers.clone())
            .with_sni_route("reload.example.test", "up_a");
        let snap_swap = Arc::new(ArcSwap::from_pointee(snap_v1));
        let mut svc = StreamProxyService::new(Arc::clone(&snap_swap));
        svc.bind_listeners().await?;
        let listen_addr = svc
            .bound_socket_addrs()
            .first()
            .map(|(_, _, addr)| *addr)
            .ok_or("missing bound listener")?;

        let (sd_tx, sd_rx) = watch::channel(false);
        let svc_handle = tokio::spawn(async move {
            svc.start_service(
                #[cfg(unix)]
                None,
                sd_rx,
                1,
            )
            .await;
        });

        let hello = build_tls_client_hello_with_sni("reload.example.test");
        let pp_v2 =
            encode_proxy_protocol_v2("203.0.113.10:44444".parse()?, "198.51.100.1:443".parse()?);
        let mut wire = pp_v2;
        wire.extend_from_slice(&hello);

        let mut c1 = TcpStream::connect(listen_addr).await?;
        c1.write_all(&wire).await?;
        c1.shutdown().await?;
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await?;
        assert!(r1.starts_with(b"A|"));
        assert_eq!(r1.get(2..), Some(hello.as_slice()));

        // Tier-1 hot-reload: remap reload.example.test -> up_b atomically
        let snap_v2 = compile_stream_snapshot_from_upstreams(upstreams, servers)
            .with_sni_route("reload.example.test", "up_b");
        snap_swap.store(Arc::new(snap_v2));

        let mut c2 = TcpStream::connect(listen_addr).await?;
        c2.write_all(&wire).await?;
        c2.shutdown().await?;
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await?;
        assert!(r2.starts_with(b"B|"));
        assert_eq!(r2.get(2..), Some(hello.as_slice()));

        let _ = sd_tx.send(true);
        let _ = svc_handle.await;
        Ok(())
    }

    #[test]
    fn outbound_proxy_protocol_v1_and_v2_roundtrip_via_scanner() -> TestResult {
        let src: SocketAddr = "192.0.2.42:51234".parse()?;
        let dst: SocketAddr = "198.51.100.9:443".parse()?;

        let v1 = encode_proxy_protocol_v1(src, dst);
        assert_eq!(
            scan_proxy_protocol(&v1),
            ProxyProtocolScan::Complete {
                header_len: v1.len(),
                meta: Some(crate::proxy::ProxyProtocolClientMeta { client_addr: src }),
            }
        );

        let v2 = encode_proxy_protocol_v2(src, dst);
        assert_eq!(
            scan_proxy_protocol(&v2),
            ProxyProtocolScan::Complete {
                header_len: v2.len(),
                meta: Some(crate::proxy::ProxyProtocolClientMeta { client_addr: src }),
            }
        );
        Ok(())
    }

    #[test]
    fn stream_map_wildcards_regex_and_static_vs_dynamic_ssrf_origin() -> TestResult {
        let map_cfg = MapConfig {
            source: "$ssl_preread_server_name".to_owned(),
            target: "tls_backend".to_owned(),
            hostnames: true,
            default_value: Some("127.0.0.1:18459".to_owned()),
            entries: vec![
                ("news.test".to_owned(), "127.0.0.1:18456".to_owned()),
                (".api.news.test".to_owned(), "127.0.0.1:18457".to_owned()),
                ("*.edge.news.test".to_owned(), "127.0.0.1:18458".to_owned()),
                (
                    "~*^shard-([0-9]+)\\.dyn\\.test$".to_owned(),
                    "$1.internal:8443".to_owned(),
                ),
            ],
        };

        let snap = CompiledStreamSnapshot::compile(
            &StreamConfig {
                upstreams: BTreeMap::new(),
                maps: vec![map_cfg],
                servers: Vec::new(),
            },
            None,
        );
        let lo: IpAddr = "127.0.0.1".parse()?;

        // Static operator literal -> is_dynamic MUST be false (loopback literal allowed).
        assert_eq!(
            snap.resolve_target_with_origin("$tls_backend", Some("NEWS.TEST."), lo),
            Some(("127.0.0.1:18456".to_owned(), false))
        );
        assert_eq!(
            snap.resolve_target_with_origin("$tls_backend", Some("api.news.test"), lo),
            Some(("127.0.0.1:18457".to_owned(), false))
        );
        assert_eq!(
            snap.resolve_target_with_origin("$tls_backend", Some("v2.api.news.test"), lo),
            Some(("127.0.0.1:18457".to_owned(), false))
        );
        assert_eq!(
            snap.resolve_target_with_origin("$tls_backend", Some("cdn.edge.news.test"), lo),
            Some(("127.0.0.1:18458".to_owned(), false))
        );
        assert_eq!(
            snap.resolve_target_with_origin("$tls_backend", Some("unknown.example"), lo),
            Some(("127.0.0.1:18459".to_owned(), false))
        );

        // Variable-interpolated regex capture target -> is_dynamic MUST be true (SSRF guard enforced).
        assert_eq!(
            snap.resolve_target_with_origin("$tls_backend", Some("shard-42.dyn.test"), lo),
            Some(("42.internal:8443".to_owned(), true))
        );
        Ok(())
    }
}
