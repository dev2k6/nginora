//! Parsers and normalizers for Nginx sizes, durations, request rates, CIDRs, booleans,
//! listener socket addresses, variable references, and `proxy_pass` targets.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nginora_ast::{ArgKind, Argument};

use crate::{DurationSpec, RateSpec, SizeBytes};

impl SizeBytes {
    /// Parses an Nginx byte-size literal (`0`, `1024`, `64k`, `64K`, `10m`, `10M`, `2g`, `2G`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty size value".to_owned());
        }

        let (num_str, multiplier) = if let Some(prefix) = s.strip_suffix(['k', 'K']) {
            (prefix, 1024_u64)
        } else if let Some(prefix) = s.strip_suffix(['m', 'M']) {
            (prefix, 1024_u64 * 1024)
        } else if let Some(prefix) = s.strip_suffix(['g', 'G']) {
            (prefix, 1024_u64 * 1024 * 1024)
        } else {
            (s, 1_u64)
        };

        if num_str.is_empty() || !num_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!(
                "invalid size '{raw}': expected non-negative integer with optional k/m/g suffix"
            ));
        }

        let value = num_str
            .parse::<u64>()
            .map_err(|_| format!("size '{raw}' overflows 64-bit integer"))?;
        let bytes = value
            .checked_mul(multiplier)
            .ok_or_else(|| format!("size '{raw}' overflows 64-bit byte count"))?;

        Ok(Self(bytes))
    }
}

impl DurationSpec {
    /// Parses an Nginx duration literal (`50ms`, `30s`, `65`, `5m`, `2h`, `30d`, `1w`, `1M`, `1y`,
    /// or compound forms such as `1h30m` / `1m 30s`). Bare numbers default to seconds.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty duration value".to_owned());
        }

        let mut total_millis: u64 = 0;
        let mut parsed_any = false;

        for token in s.split_whitespace() {
            let mut chars = token.chars().peekable();
            while chars.peek().is_some() {
                let mut digits = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_ascii_digit() {
                        digits.push(ch);
                        let _ = chars.next();
                    } else {
                        break;
                    }
                }

                if digits.is_empty() {
                    return Err(format!(
                        "invalid duration '{raw}': expected numeric value before unit"
                    ));
                }

                let mut unit = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_ascii_alphabetic() {
                        unit.push(ch);
                        let _ = chars.next();
                    } else if ch.is_ascii_digit() {
                        break;
                    } else {
                        return Err(format!("invalid character '{ch}' in duration '{raw}'"));
                    }
                }

                let count = digits
                    .parse::<u64>()
                    .map_err(|_| format!("duration '{raw}' overflows 64-bit integer"))?;

                let unit_millis: u64 = match unit.as_str() {
                    "ms" => 1,
                    "" | "s" => 1_000,
                    "m" => 60 * 1_000,
                    "h" => 3_600 * 1_000,
                    "d" => 86_400 * 1_000,
                    "w" => 7 * 86_400 * 1_000,
                    "M" => 30 * 86_400 * 1_000,
                    "y" => 365 * 86_400 * 1_000,
                    _ => {
                        return Err(format!(
                            "unknown duration unit '{unit}' in '{raw}' (expected ms, s, m, h, d, w, M, y)"
                        ));
                    }
                };

                let part_millis = count
                    .checked_mul(unit_millis)
                    .ok_or_else(|| format!("duration '{raw}' overflows 64-bit milliseconds"))?;
                total_millis = total_millis
                    .checked_add(part_millis)
                    .ok_or_else(|| format!("duration '{raw}' overflows 64-bit milliseconds"))?;
                parsed_any = true;
            }
        }

        if !parsed_any {
            return Err(format!("invalid duration '{raw}'"));
        }

        Ok(Self {
            millis: total_millis,
        })
    }
}

impl RateSpec {
    /// Parses an Nginx request rate specification (`100r/s`, `30r/m`, or `rate=100r/s`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let body = trimmed.strip_prefix("rate=").unwrap_or(trimmed);
        let (num_str, unit_str) = body
            .split_once("r/")
            .ok_or_else(|| format!("invalid rate '{raw}': expected '<N>r/s' or '<N>r/m'"))?;

        if num_str.is_empty() || !num_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("invalid request count in rate '{raw}'"));
        }

        let requests = num_str
            .parse::<u64>()
            .map_err(|_| format!("rate '{raw}' overflows 64-bit integer"))?;
        if requests == 0 {
            return Err(format!(
                "rate '{raw}' must allow at least 1 request per period"
            ));
        }

        let period = match unit_str {
            "s" => DurationSpec::from_secs(1),
            "m" => DurationSpec::from_secs(60),
            _ => {
                return Err(format!(
                    "unsupported rate period '{unit_str}' in '{raw}' (expected 's' or 'm')"
                ));
            }
        };

        Ok(Self { requests, period })
    }
}

/// Parses an Nginx `on` / `off` boolean argument.
pub fn parse_on_off(raw: &str) -> Result<bool, String> {
    match raw {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("expected 'on' or 'off', found '{raw}'")),
    }
}

/// Parses an IPv4/IPv6 CIDR block (`10.0.0.0/8`, `2001:db8::/32`) or single IP (`127.0.0.1`, `::1`).
pub fn parse_cidr_or_ip(raw: &str) -> Result<IpNet, String> {
    if let Ok(net) = raw.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(format!("invalid IP address or CIDR '{raw}'"))
}

/// Parses a Unix file mode string in octal (e.g., `"0660"` or `"660"` -> `0o660`).
pub fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 5 || !trimmed.chars().all(|c| ('0'..='7').contains(&c))
    {
        return Err(format!(
            "invalid octal file mode '{raw}' (expected e.g. 0660)"
        ));
    }
    let mode =
        u32::from_str_radix(trimmed, 8).map_err(|_| format!("invalid octal file mode '{raw}'"))?;
    if mode > 0o7777 {
        return Err(format!("octal file mode '{raw}' exceeds 07777"));
    }
    Ok(mode)
}

/// Normalizes an Nginx `listen` address token (`80`, `*:80`, `[::]:443`, `127.0.0.1:8080`,
/// `127.0.0.1`, `[::]`, `unix:/path/to.sock`) into canonical form.
pub fn normalize_listen_addr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty listen address".to_owned());
    }

    if let Some(sock_path) = s.strip_prefix("unix:") {
        if sock_path.is_empty() {
            return Err("unix domain socket path after 'unix:' cannot be empty".to_owned());
        }
        return Ok(s.to_owned());
    }

    // Pure port number: e.g. `80` -> `0.0.0.0:80`
    if s.chars().all(|c| c.is_ascii_digit()) {
        let port = parse_valid_port(s)?;
        return Ok(format!("0.0.0.0:{port}"));
    }

    // Bracketed IPv6: `[::]:80`, `[::]`, `[2001:db8::1]:443`
    if let Some(after_open) = s.strip_prefix('[') {
        let (ipv6_str, rest) = after_open
            .split_once(']')
            .ok_or_else(|| format!("unclosed IPv6 bracket in listen address '{raw}'"))?;
        let ipv6 = ipv6_str
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("invalid IPv6 address '{ipv6_str}' in '{raw}'"))?;
        let port = if rest.is_empty() {
            80_u16
        } else if let Some(port_str) = rest.strip_prefix(':') {
            parse_valid_port(port_str)?
        } else {
            return Err(format!(
                "invalid trailing characters '{rest}' in listen address '{raw}'"
            ));
        };
        return Ok(format!("[{ipv6}]:{port}"));
    }

    // `host:port` or `*:port`
    if let Some((host_part, port_str)) = s.rsplit_once(':') {
        // Make sure it wasn't an unbracketed IPv6 literal with multiple colons
        if host_part.contains(':') {
            return Err(format!(
                "IPv6 listen address '{raw}' must be enclosed in brackets (e.g. '[::]:80')"
            ));
        }
        let port = parse_valid_port(port_str)?;
        if host_part == "*" || host_part.is_empty() {
            return Ok(format!("0.0.0.0:{port}"));
        }
        if host_part.eq_ignore_ascii_case("localhost") {
            return Ok(format!("127.0.0.1:{port}"));
        }
        validate_listen_host(host_part)?;
        return Ok(format!("{host_part}:{port}"));
    }

    // Bare host or IPv4 without port defaults to port 80 in Nginx
    if s == "*" {
        return Ok("0.0.0.0:80".to_owned());
    }
    if s.eq_ignore_ascii_case("localhost") {
        return Ok("127.0.0.1:80".to_owned());
    }
    validate_listen_host(s)?;
    Ok(format!("{s}:80"))
}

fn parse_valid_port(port_str: &str) -> Result<u16, String> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid TCP port '{port_str}' (must be 1..=65535)"))?;
    if port == 0 {
        return Err("TCP port 0 is not permitted in static configuration".to_owned());
    }
    Ok(port)
}

fn validate_listen_host(host: &str) -> Result<(), String> {
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Ok(());
    }
    Err(format!("invalid host or IP '{host}' in listen directive"))
}

/// Extracts the numeric TCP port from a normalized `listen` address (`None` for `unix:...`).
#[must_use]
pub fn extract_listen_port(normalized_addr: &str) -> Option<u16> {
    if normalized_addr.starts_with("unix:") {
        return None;
    }
    normalized_addr
        .rsplit_once(':')
        .and_then(|(_, port_str)| port_str.parse::<u16>().ok())
}

/// Returns `true` if a TCP listen address (`host:port`) is restricted to loopback
/// (`127.0.0.0/8`, `[::1]`, or `localhost` with a valid port).
#[must_use]
pub fn is_loopback_listen_addr(normalized_addr: &str) -> bool {
    let s = normalized_addr.trim();
    if let Some(after_open) = s.strip_prefix('[') {
        if let Some((ipv6_str, rest)) = after_open.split_once(']') {
            let port_ok = rest.is_empty()
                || rest
                    .strip_prefix(':')
                    .is_some_and(|p| parse_valid_port(p).is_ok());
            if port_ok && let Ok(ip) = ipv6_str.parse::<Ipv6Addr>() {
                return ip.is_loopback();
            }
        }
        return false;
    }
    let host = if let Some((h, port_str)) = s.rsplit_once(':') {
        if h.contains(':') || parse_valid_port(port_str).is_err() {
            return false;
        }
        h
    } else {
        s
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return ip.is_loopback();
    }
    false
}

/// Default hardened SSRF deny CIDR list for dynamic variable `proxy_pass` targets (`NGN-SEC-005`).
///
/// Covers RFC 1918 private networks, IPv4/IPv6 loopback, link-local / cloud metadata
/// (`169.254.0.0/16`, `fe80::/10`), RFC 6598 CGNAT (`100.64.0.0/10`), `"this"` network
/// (`0.0.0.0/8`), IPv6 unspecified (`::/128`), IPv6 ULA (`fc00::/7`), and IPv4-mapped IPv6
/// (`::ffff:0:0/96`).
#[must_use]
pub fn default_upstream_deny_cidrs() -> Vec<IpNet> {
    let v4_specs: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(0, 0, 0, 0), 8),
    ];
    let v6_specs: &[(Ipv6Addr, u8)] = &[
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    ];

    let mut out = Vec::with_capacity(v4_specs.len() + v6_specs.len());
    for &(ip, prefix) in v4_specs {
        if let Ok(net) = Ipv4Net::new(ip, prefix) {
            out.push(IpNet::V4(net));
        }
    }
    for &(ip, prefix) in v6_specs {
        if let Ok(net) = Ipv6Net::new(ip, prefix) {
            out.push(IpNet::V6(net));
        }
    }
    out
}

/// Validates an `upstream { server <addr>; }` peer endpoint, rejecting `.conf` injection
/// metacharacters, control characters, and whitespace.
pub fn validate_upstream_peer_addr(raw: &str) -> Result<(), String> {
    let s = raw.trim();
    if s.is_empty() || s.len() != raw.len() {
        return Err(
            "upstream server address cannot be empty or contain leading/trailing whitespace"
                .to_owned(),
        );
    }
    if s.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, ';' | '{' | '}' | '#' | '"' | '\'')
    }) {
        return Err(
            "upstream server address contains forbidden whitespace, control, or '.conf' metacharacters"
                .to_owned(),
        );
    }
    if let Some(sock) = s.strip_prefix("unix:") {
        if sock.is_empty() {
            return Err("unix upstream server socket path cannot be empty".to_owned());
        }
        return Ok(());
    }
    Ok(())
}

/// Validates a `grpc_pass` target (`grpc://...`, `grpcs://...`, bare upstream name, `host:port`,
/// `unix:/path`, or `$var`).
pub fn validate_grpc_pass_target(raw: &str) -> Result<(), String> {
    let s = raw.trim();
    if s.is_empty() || s.len() != raw.len() {
        return Err(
            "grpc_pass target cannot be empty or contain leading/trailing whitespace".to_owned(),
        );
    }
    if s.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, ';' | '{' | '}' | '#' | '"' | '\'')
    }) {
        return Err(
            "grpc_pass target contains forbidden whitespace, control, or '.conf' metacharacters"
                .to_owned(),
        );
    }
    if let Some((scheme, rest)) = s.split_once("://") {
        if !matches!(scheme, "grpc" | "grpcs") {
            return Err(format!(
                "invalid grpc_pass scheme '{scheme}://': expected 'grpc://', 'grpcs://', or bare upstream/host[:port]"
            ));
        }
        if rest.is_empty() {
            return Err(format!(
                "invalid grpc_pass target '{raw}': missing upstream host after '{scheme}://'"
            ));
        }
        return Ok(());
    }
    validate_upstream_peer_addr(s)
}

/// Validates an Nginx `listen ... so_keepalive=<val>` value (`on`, `off`, or `keepidle:keepintvl:keepcnt`).
pub fn validate_so_keepalive(raw: &str) -> Result<(), String> {
    if matches!(raw, "on" | "off") {
        return Ok(());
    }
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 || parts.iter().all(|p| p.is_empty()) {
        return Err(format!(
            "invalid so_keepalive '{raw}': expected 'on', 'off', or 'keepidle:keepintvl:keepcnt'"
        ));
    }
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx < 2 {
            DurationSpec::parse(part)
                .map_err(|_| format!("invalid so_keepalive duration '{part}' in '{raw}'"))?;
        } else if part.parse::<u32>().is_err() {
            return Err(format!(
                "invalid so_keepalive probe count '{part}' in '{raw}'"
            ));
        }
    }
    Ok(())
}

/// Extracts `(key, value)` from an AST [`Argument`], handling both `ArgKind::KvQuoted`
/// (`key="val"`) and unquoted `key=val` arguments seamlessly.
#[must_use]
pub fn extract_kv(arg: &Argument) -> Option<(&str, &str)> {
    match &arg.kind {
        ArgKind::KvQuoted { key, .. } => {
            let prefix = format!("{key}=");
            if let Some(val) = arg.value.strip_prefix(&prefix) {
                Some((key.as_str(), val))
            } else {
                Some((key.as_str(), arg.value.as_str()))
            }
        }
        _ => arg.value.split_once('='),
    }
}

/// Returns the full semantic string of an [`Argument`], reconstructing `key=value` if
/// `ArgKind::KvQuoted` stored only the value portion in `arg.value`.
#[must_use]
pub fn arg_full_text(arg: &Argument) -> Cow<'_, str> {
    match &arg.kind {
        ArgKind::KvQuoted { key, .. } => {
            let prefix = format!("{key}=");
            if arg.value.starts_with(&prefix) {
                Cow::Borrowed(arg.value.as_str())
            } else {
                Cow::Owned(format!("{key}={}", arg.value))
            }
        }
        _ => Cow::Borrowed(arg.value.as_str()),
    }
}

/// Returns `true` if `s` contains at least one unescaped Nginx variable (`$foo` or `${foo}`).
#[must_use]
pub fn contains_unescaped_var(s: &str) -> bool {
    let mut escaped = false;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '$'
            && let Some(&next) = chars.peek()
            && (next == '{' || next.is_ascii_alphanumeric() || next == '_')
        {
            return true;
        }
    }
    false
}

/// Extracts all unescaped variable names (without leading `$`) referenced in a template string.
#[must_use]
pub fn extract_var_references(s: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let mut escaped = false;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '$' {
            if chars.peek() == Some(&'{') {
                let _ = chars.next();
                let mut name = String::new();
                while let Some(&c) = chars.peek() {
                    let _ = chars.next();
                    if c == '}' {
                        break;
                    }
                    name.push(c);
                }
                if !name.is_empty() {
                    vars.push(name);
                }
            } else {
                let mut name = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        name.push(c);
                        let _ = chars.next();
                    } else {
                        break;
                    }
                }
                if !name.is_empty() {
                    vars.push(name);
                }
            }
        }
    }
    vars
}

/// Parsed structure of a `proxy_pass` target URL for semantic validation and linting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxyPass<'a> {
    /// Scheme (`"http"` or `"https"`).
    pub scheme: &'a str,
    /// Upstream name, `host[:port]`, or `unix:/path`.
    pub authority: &'a str,
    /// Optional URI component (e.g., `"/"`, `"/v2/"`, `"/v2"`), if present after authority.
    pub uri: Option<&'a str>,
    /// Whether the target expression contains any unescaped `$var`.
    pub has_variables: bool,
}

/// Parses and validates a `proxy_pass` URL (`http://...` or `https://...`).
pub fn parse_proxy_pass_target(target: &str) -> Result<ParsedProxyPass<'_>, String> {
    let trimmed = target.trim();
    let (scheme, after_scheme) = if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else {
        return Err(format!(
            "invalid proxy_pass URL '{target}': must start with 'http://' or 'https://'"
        ));
    };

    if after_scheme.is_empty() {
        return Err(format!(
            "invalid proxy_pass URL '{target}': missing upstream host or unix socket"
        ));
    }

    let has_variables = contains_unescaped_var(trimmed);

    if let Some(after_unix) = after_scheme.strip_prefix("unix:") {
        if after_unix.is_empty() {
            return Err(format!(
                "invalid proxy_pass URL '{target}': missing unix socket path"
            ));
        }
        // Nginx UDS syntax with URI: `http://unix:/tmp/backend.socket:/uri/`
        if let Some((sock_path, uri)) = after_unix.split_once(':') {
            if sock_path.is_empty() {
                return Err(format!(
                    "invalid proxy_pass URL '{target}': empty unix socket path"
                ));
            }
            if !uri.starts_with('/') && !uri.starts_with('$') {
                return Err(format!(
                    "invalid proxy_pass URI '{uri}' after unix socket in '{target}': must start with '/'"
                ));
            }
            let authority_len = "unix:".len() + sock_path.len();
            let authority = after_scheme
                .split_at_checked(authority_len)
                .map_or(after_scheme, |(a, _)| a);
            return Ok(ParsedProxyPass {
                scheme,
                authority,
                uri: Some(uri),
                has_variables,
            });
        }
        return Ok(ParsedProxyPass {
            scheme,
            authority: after_scheme,
            uri: None,
            has_variables,
        });
    }

    // Standard host/upstream syntax: `http://backend` or `http://backend/uri`
    if let Some((authority, _)) = after_scheme.split_once('/') {
        if authority.is_empty() {
            return Err(format!(
                "invalid proxy_pass URL '{target}': missing upstream host before '/'"
            ));
        }
        let uri = after_scheme.strip_prefix(authority);
        Ok(ParsedProxyPass {
            scheme,
            authority,
            uri,
            has_variables,
        })
    } else {
        Ok(ParsedProxyPass {
            scheme,
            authority: after_scheme,
            uri: None,
            has_variables,
        })
    }
}

fn forbidden_outbound_v4_reason(v4: Ipv4Addr) -> Option<&'static str> {
    let [oct0, oct1, _, _] = v4.octets();
    if oct0 == 0 {
        return Some("unspecified IPv4 address (0.0.0.0/8) is forbidden");
    }
    if v4.is_link_local() {
        return Some("link-local/metadata IPv4 address (169.254.0.0/16) is forbidden");
    }
    if v4.is_private() {
        return Some("non-loopback private IPv4 address is forbidden");
    }
    if oct0 == 100 && (oct1 & 0xC0) == 64 {
        return Some("CGNAT private IPv4 address (100.64.0.0/10) is forbidden");
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Some("multicast/broadcast IPv4 address is forbidden");
    }
    None
}

fn forbidden_outbound_v6_reason(v6: Ipv6Addr) -> Option<&'static str> {
    if v6.is_unspecified() {
        return Some("unspecified IPv6 address (::) is forbidden");
    }
    if v6.to_ipv4_mapped().is_some() {
        return Some("IPv4-mapped IPv6 address is forbidden");
    }
    let [s0, ..] = v6.segments();
    if (s0 & 0xFFC0) == 0xFE80 {
        return Some("link-local/metadata IPv6 address (fe80::/10) is forbidden");
    }
    if (s0 & 0xFE00) == 0xFC00 {
        return Some("non-loopback unique-local IPv6 address (fc00::/7) is forbidden");
    }
    if v6.is_multicast() {
        return Some("multicast IPv6 address is forbidden");
    }
    None
}

/// Validates an outbound control-plane HTTPS URL (`acme.directory`, `auth_jwt_jwks_uri`).
///
/// Enforces `https://` for non-loopback targets, permits `http://` ONLY for literal loopback
/// (`127.0.0.1`, `[::1]`, or `localhost`) when `allow_loopback_http` is `true`, and blocks
/// metadata (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::`), and non-loopback
/// private IP literals.
pub(crate) fn validate_outbound_https_url(
    raw: &str,
    field: &str,
    allow_loopback_http: bool,
) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() != raw.len()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7F || matches!(b, b'\\' | b';' | b'"' | b'\''))
    {
        return Err(format!(
            "invalid {field} '{raw}': contains forbidden whitespace or control characters"
        ));
    }

    let (is_http, after_scheme) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err(format!("invalid {field} '{raw}': expected 'https://' URL"));
    };

    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "invalid {field} '{raw}': missing or malformed authority"
        ));
    }

    let (host, is_bracketed_v6) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_str, port_part)) = after_open.split_once(']') else {
            return Err(format!(
                "invalid {field} '{raw}': unclosed IPv6 bracket in authority"
            ));
        };
        if !port_part.is_empty() {
            let Some(port_str) = port_part.strip_prefix(':') else {
                return Err(format!(
                    "invalid {field} '{raw}': malformed port after IPv6 address"
                ));
            };
            parse_valid_port(port_str).map_err(|msg| format!("invalid {field} '{raw}': {msg}"))?;
        }
        (v6_str, true)
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if h.contains(':') {
            return Err(format!(
                "invalid {field} '{raw}': IPv6 literal must be bracketed"
            ));
        }
        parse_valid_port(port_str).map_err(|msg| format!("invalid {field} '{raw}': {msg}"))?;
        (h, false)
    } else {
        (authority, false)
    };

    if host.is_empty() {
        return Err(format!("invalid {field} '{raw}': missing host"));
    }

    let is_literal_loopback = if is_bracketed_v6 {
        let Ok(v6) = host.parse::<Ipv6Addr>() else {
            return Err(format!(
                "invalid {field} '{raw}': invalid IPv6 host literal"
            ));
        };
        if let Some(reason) = forbidden_outbound_v6_reason(v6) {
            return Err(format!("invalid {field} '{raw}': {reason}"));
        }
        host == "::1"
    } else if let Ok(v4) = host.parse::<Ipv4Addr>() {
        if let Some(reason) = forbidden_outbound_v4_reason(v4) {
            return Err(format!("invalid {field} '{raw}': {reason}"));
        }
        host == "127.0.0.1"
    } else {
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(format!("invalid {field} '{raw}': invalid hostname"));
        }
        host.eq_ignore_ascii_case("localhost")
    };

    if is_http && (!allow_loopback_http || !is_literal_loopback) {
        return Err(format!(
            "invalid {field} '{raw}': plaintext 'http://' is forbidden for non-loopback or API-pushed targets (use 'https://')"
        ));
    }

    Ok(())
}
