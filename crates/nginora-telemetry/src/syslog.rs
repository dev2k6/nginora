//! Nginx-compatible `syslog:server=...` parser, RFC 3164 message formatter, and
//! non-blocking UDP / Unix-datagram transports for `access_log` and `error_log`.

use std::fmt;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use time::{Month, OffsetDateTime};

use crate::error::TelemetryError;

/// Default syslog UDP port when omitted in `syslog:server=<host>`.
pub const DEFAULT_SYSLOG_PORT: u16 = 514;

/// Default syslog tag matching Nginx/Nginora conventions.
pub const DEFAULT_SYSLOG_TAG: &str = "nginora";

/// Maximum RFC 3164 datagram payload bytes emitted to avoid UDP `EMSGSIZE`.
pub const MAX_SYSLOG_DATAGRAM_BYTES: usize = 60 * 1024;

/// Standard RFC 3164 / Nginx syslog facility codes (`0..=23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SyslogFacility {
    Kern = 0,
    User = 1,
    Mail = 2,
    Daemon = 3,
    Auth = 4,
    Syslog = 5,
    Lpr = 6,
    News = 7,
    Uucp = 8,
    Cron = 9,
    AuthPriv = 10,
    Ftp = 11,
    Ntp = 12,
    Audit = 13,
    Alert = 14,
    Clock = 15,
    Local0 = 16,
    Local1 = 17,
    Local2 = 18,
    Local3 = 19,
    Local4 = 20,
    Local5 = 21,
    Local6 = 22,
    #[default]
    Local7 = 23,
}

impl SyslogFacility {
    /// Parses a facility name (e.g., `"local7"`, `"daemon"`, `"authpriv"`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "kern" => Some(Self::Kern),
            "user" => Some(Self::User),
            "mail" => Some(Self::Mail),
            "daemon" => Some(Self::Daemon),
            "auth" => Some(Self::Auth),
            "syslog" => Some(Self::Syslog),
            "lpr" => Some(Self::Lpr),
            "news" => Some(Self::News),
            "uucp" => Some(Self::Uucp),
            "cron" => Some(Self::Cron),
            "authpriv" => Some(Self::AuthPriv),
            "ftp" => Some(Self::Ftp),
            "ntp" => Some(Self::Ntp),
            "audit" => Some(Self::Audit),
            "alert" => Some(Self::Alert),
            "clock" => Some(Self::Clock),
            "local0" => Some(Self::Local0),
            "local1" => Some(Self::Local1),
            "local2" => Some(Self::Local2),
            "local3" => Some(Self::Local3),
            "local4" => Some(Self::Local4),
            "local5" => Some(Self::Local5),
            "local6" => Some(Self::Local6),
            "local7" => Some(Self::Local7),
            _ => None,
        }
    }

    /// Returns the numeric RFC 3164 facility code (`0..=23`).
    #[inline]
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Standard RFC 3164 / Nginx syslog severity codes (`0..=7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SyslogSeverity {
    Emerg = 0,
    Alert = 1,
    Crit = 2,
    Error = 3,
    Warn = 4,
    Notice = 5,
    #[default]
    Info = 6,
    Debug = 7,
}

impl SyslogSeverity {
    /// Parses a severity name (e.g., `"info"`, `"warn"`, `"error"`, `"emerg"`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "emerg" => Some(Self::Emerg),
            "alert" => Some(Self::Alert),
            "crit" => Some(Self::Crit),
            "error" | "err" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "notice" => Some(Self::Notice),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }

    /// Maps a [`tracing::Level`] onto the closest RFC 3164 [`SyslogSeverity`].
    #[inline]
    #[must_use]
    pub const fn from_tracing_level(level: tracing::Level) -> Self {
        match level {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warn,
            tracing::Level::INFO => Self::Info,
            tracing::Level::DEBUG | tracing::Level::TRACE => Self::Debug,
        }
    }

    /// Returns the numeric RFC 3164 severity code (`0..=7`).
    #[inline]
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Destination socket endpoint parsed from `syslog:server=<...>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SyslogServer {
    /// UDP endpoint (`<host>:<port>`, defaulting port to `514`).
    Udp {
        /// Hostname or IP literal (without brackets for IPv6).
        host: String,
        /// Destination UDP port.
        port: u16,
    },
    /// Unix datagram socket (`unix:/path/to/socket`).
    Unix(PathBuf),
}

impl SyslogServer {
    /// Parses the `server=` value (`<host:port>`, `<[ipv6]:port>`, or `unix:/path`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidSyslogSpec`] if the server address is empty or malformed.
    pub fn parse(raw: &str) -> Result<Self, TelemetryError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.bytes().any(|b| b < 0x21 || b == 0x7F)
            || trimmed.contains('\0')
        {
            return Err(TelemetryError::InvalidSyslogSpec(
                "syslog server address must be non-empty printable ASCII without whitespace"
                    .to_owned(),
            ));
        }

        if let Some(unix_path) = trimmed.strip_prefix("unix:") {
            if unix_path.is_empty() {
                return Err(TelemetryError::InvalidSyslogSpec(
                    "syslog unix: socket path cannot be empty".to_owned(),
                ));
            }
            return Ok(Self::Unix(PathBuf::from(unix_path)));
        }

        // Bracketed IPv6: `[::1]:5140` or `[::1]`
        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some((ip_part, after_bracket)) = rest.split_once(']') else {
                return Err(TelemetryError::InvalidSyslogSpec(format!(
                    "unclosed IPv6 bracket in syslog server '{trimmed}'"
                )));
            };
            let ip: Ipv6Addr = ip_part.parse().map_err(|_| {
                TelemetryError::InvalidSyslogSpec(format!(
                    "invalid IPv6 address in syslog server '{trimmed}'"
                ))
            })?;
            let port = if after_bracket.is_empty() {
                DEFAULT_SYSLOG_PORT
            } else if let Some(port_str) = after_bracket.strip_prefix(':') {
                parse_nonzero_port(port_str)?
            } else {
                return Err(TelemetryError::InvalidSyslogSpec(format!(
                    "invalid suffix after IPv6 address in syslog server '{trimmed}'"
                )));
            };
            return Ok(Self::Udp {
                host: ip.to_string(),
                port,
            });
        }

        // Bare IP address without explicit port (e.g. `127.0.0.1` or `::1`)
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Udp {
                host: ip.to_string(),
                port: DEFAULT_SYSLOG_PORT,
            });
        }

        // `<host>:<port>` or bare `<host>`
        if let Some((host_part, port_str)) = trimmed.rsplit_once(':') {
            if host_part.is_empty() || host_part.contains(':') {
                return Err(TelemetryError::InvalidSyslogSpec(format!(
                    "invalid host:port in syslog server '{trimmed}'"
                )));
            }
            let port = parse_nonzero_port(port_str)?;
            return Ok(Self::Udp {
                host: host_part.to_owned(),
                port,
            });
        }

        Ok(Self::Udp {
            host: trimmed.to_owned(),
            port: DEFAULT_SYSLOG_PORT,
        })
    }

    /// Returns a canonical representation suitable for deduplicating identical syslog writers.
    #[must_use]
    pub fn canonical_key(&self) -> Self {
        match self {
            Self::Udp { host, port } => Self::Udp {
                host: host.to_ascii_lowercase(),
                port: *port,
            },
            Self::Unix(path) => Self::Unix(canonicalize_unix_socket_path(path)),
        }
    }
}

impl fmt::Display for SyslogServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Udp { host, port } => {
                if host.contains(':') {
                    write!(f, "[{host}]:{port}")
                } else {
                    write!(f, "{host}:{port}")
                }
            }
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

fn parse_nonzero_port(raw: &str) -> Result<u16, TelemetryError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| TelemetryError::InvalidSyslogSpec(format!("invalid syslog port '{raw}'")))?;
    if port == 0 {
        return Err(TelemetryError::InvalidSyslogSpec(
            "syslog port cannot be 0".to_owned(),
        ));
    }
    Ok(port)
}

fn canonicalize_unix_socket_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if let Ok(canon) = std::fs::canonicalize(&normalized) {
        return canon;
    }
    if let Some(parent) = normalized.parent()
        && !parent.as_os_str().is_empty()
        && let Some(file_name) = normalized.file_name()
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(file_name);
    }
    normalized
}

/// Parsed Nginx `syslog:server=<...>[,facility=...][,tag=...][,severity=...][,nohostname]` config.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SyslogTargetConfig {
    /// Destination UDP or Unix datagram server.
    pub server: SyslogServer,
    /// Syslog facility (default `local7`).
    pub facility: SyslogFacility,
    /// Default syslog severity (default `info`).
    pub severity: SyslogSeverity,
    /// Syslog tag (default `"nginora"`).
    pub tag: String,
    /// Omit local hostname from RFC 3164 header (`nohostname`).
    pub nohostname: bool,
}

impl SyslogTargetConfig {
    /// Returns `true` if `target` uses the `syslog:` scheme.
    #[inline]
    #[must_use]
    pub fn is_syslog_target(target: &str) -> bool {
        target.starts_with("syslog:")
    }

    /// Parses an Nginx `syslog:` specification string.
    ///
    /// Format:
    /// `syslog:server=<host:port|unix:/path>[,facility=local7][,tag=nginora][,severity=info][,nohostname]`
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidSyslogSpec`] on missing `server=`, unknown keys/values,
    /// or invalid tag/address syntax.
    pub fn parse(raw: &str) -> Result<Self, TelemetryError> {
        let Some(body) = raw.strip_prefix("syslog:") else {
            return Err(TelemetryError::InvalidSyslogSpec(format!(
                "syslog target must begin with 'syslog:': '{raw}'"
            )));
        };
        if body.trim().is_empty() {
            return Err(TelemetryError::InvalidSyslogSpec(
                "empty syslog: specification; expected server=...".to_owned(),
            ));
        }

        let mut server: Option<SyslogServer> = None;
        let mut facility = SyslogFacility::Local7;
        let mut severity = SyslogSeverity::Info;
        let mut tag = DEFAULT_SYSLOG_TAG.to_owned();
        let mut nohostname = false;

        for token in body.split(',') {
            let part = token.trim();
            if part.is_empty() {
                return Err(TelemetryError::InvalidSyslogSpec(format!(
                    "empty parameter in syslog specification '{raw}'"
                )));
            }
            if part == "nohostname" {
                nohostname = true;
                continue;
            }
            let Some((key, val)) = part.split_once('=') else {
                return Err(TelemetryError::InvalidSyslogSpec(format!(
                    "unknown syslog flag '{part}' (expected key=value or nohostname)"
                )));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "server" => {
                    if server.is_some() {
                        return Err(TelemetryError::InvalidSyslogSpec(
                            "duplicate 'server=' parameter in syslog specification".to_owned(),
                        ));
                    }
                    server = Some(SyslogServer::parse(val)?);
                }
                "facility" => {
                    facility = SyslogFacility::from_name(val).ok_or_else(|| {
                        TelemetryError::InvalidSyslogSpec(format!(
                            "unknown syslog facility '{val}'"
                        ))
                    })?;
                }
                "severity" => {
                    severity = SyslogSeverity::from_name(val).ok_or_else(|| {
                        TelemetryError::InvalidSyslogSpec(format!(
                            "unknown syslog severity '{val}'"
                        ))
                    })?;
                }
                "tag" => {
                    if !is_valid_syslog_tag(val) {
                        return Err(TelemetryError::InvalidSyslogSpec(format!(
                            "invalid syslog tag '{val}' (must be 1..=32 ASCII alphanumeric/'_'/'-' chars)"
                        )));
                    }
                    tag = val.to_owned();
                }
                other => {
                    return Err(TelemetryError::InvalidSyslogSpec(format!(
                        "unknown syslog parameter '{other}'"
                    )));
                }
            }
        }

        let server = server.ok_or_else(|| {
            TelemetryError::InvalidSyslogSpec(format!(
                "missing required 'server=' parameter in syslog specification '{raw}'"
            ))
        })?;

        Ok(Self {
            server,
            facility,
            severity,
            tag,
            nohostname,
        })
    }

    /// Computes the RFC 3164 `<PRI>` integer (`facility * 8 + severity`).
    #[inline]
    #[must_use]
    pub const fn priority_code(&self, severity_override: Option<SyslogSeverity>) -> u8 {
        let sev = match severity_override {
            Some(s) => s,
            None => self.severity,
        };
        self.facility.code() * 8 + sev.code()
    }

    /// Formats a single log payload into an RFC 3164 datagram (`<PRI>TIMESTAMP [HOST ]TAG: MSG`).
    pub fn format_rfc3164_into(
        &self,
        ts: SystemTime,
        severity_override: Option<SyslogSeverity>,
        hostname: &str,
        message: &[u8],
        out: &mut Vec<u8>,
    ) {
        let pri = self.priority_code(severity_override);
        let ts_str = format_rfc3164_timestamp(ts);
        let _ = write!(out, "<{pri}>{ts_str} ");
        if !self.nohostname && !hostname.is_empty() {
            out.extend_from_slice(hostname.as_bytes());
            out.push(b' ');
        }
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(b": ");

        // Trim trailing CR/LF and sanitize embedded newlines/NULs so one datagram == one log entry.
        let mut end = message.len();
        while end > 0 {
            match message.get(end - 1).copied() {
                Some(b'\n' | b'\r') => end -= 1,
                _ => break,
            }
        }
        let body = message.get(..end).unwrap_or(&[]);
        let lossy = String::from_utf8_lossy(body);
        let mut utf8_buf = [0_u8; 4];
        for ch in lossy.chars() {
            if ch.is_control() {
                let escaped = match ch {
                    '\r' => "\\r".to_owned(),
                    '\n' => "\\n".to_owned(),
                    '\t' => "\\t".to_owned(),
                    _ => {
                        let code = u32::from(ch);
                        if code <= 0xff {
                            format!("\\x{code:02x}")
                        } else {
                            format!("\\u{{{code:x}}}")
                        }
                    }
                };
                if out.len().saturating_add(escaped.len()) > MAX_SYSLOG_DATAGRAM_BYTES {
                    break;
                }
                out.extend_from_slice(escaped.as_bytes());
            } else {
                let encoded = ch.encode_utf8(&mut utf8_buf);
                if out.len().saturating_add(encoded.len()) > MAX_SYSLOG_DATAGRAM_BYTES {
                    break;
                }
                out.extend_from_slice(encoded.as_bytes());
            }
        }
    }
}

fn is_valid_syslog_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 32
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Resolves the local short hostname once at sink initialization for RFC 3164 headers.
#[must_use]
pub fn resolve_local_hostname() -> String {
    let candidates = [
        std::env::var("HOSTNAME").ok(),
        std::fs::read_to_string("/etc/hostname").ok(),
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok(),
    ];
    for candidate in candidates.into_iter().flatten() {
        let trimmed = candidate.trim();
        let short = trimmed.split('.').next().unwrap_or("");
        let sanitized: String = short
            .chars()
            .filter(|c| c.is_ascii_graphic() && *c != ' ')
            .take(64)
            .collect();
        if !sanitized.is_empty() {
            return sanitized;
        }
    }
    "localhost".to_owned()
}

/// Formats a [`SystemTime`] into RFC 3164 UTC timestamp (`"Mmm dd HH:MM:SS"` with space-padded day).
#[must_use]
pub fn format_rfc3164_timestamp(ts: SystemTime) -> String {
    let dur = ts.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let nanos = i128::try_from(dur.as_nanos()).unwrap_or(0);
    let dt = OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let month_abbr = match dt.month() {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    };
    format!(
        "{month_abbr} {:2} {:02}:{:02}:{:02}",
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

/// Non-blocking async syslog datagram sender used by the background `access_log` writer task.
#[derive(Debug)]
pub enum AsyncSyslogSender {
    /// Non-blocking `tokio::net::UdpSocket` sending RFC 3164 datagrams to `addr`.
    Udp {
        socket: tokio::net::UdpSocket,
        addr: SocketAddr,
    },
    /// Non-blocking `tokio::net::UnixDatagram` sending RFC 3164 datagrams to `path`.
    Unix {
        socket: tokio::net::UnixDatagram,
        path: PathBuf,
    },
}

impl AsyncSyslogSender {
    /// Opens an unbound non-blocking UDP or Unix datagram socket targeting `server`.
    ///
    /// Never creates files on disk.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if hostname resolution or socket creation fails.
    pub async fn open(server: &SyslogServer) -> Result<Self, TelemetryError> {
        match server {
            SyslogServer::Udp { host, port } => {
                let mut addrs = tokio::net::lookup_host((host.as_str(), *port)).await?;
                let addr = addrs.next().ok_or_else(|| {
                    TelemetryError::Io(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        format!("syslog host '{host}:{port}' resolved to no addresses"),
                    ))
                })?;
                let bind_addr = match addr {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let socket = tokio::net::UdpSocket::bind(bind_addr).await?;
                Ok(Self::Udp { socket, addr })
            }
            SyslogServer::Unix(path) => {
                let socket = tokio::net::UnixDatagram::unbound()?;
                Ok(Self::Unix {
                    socket,
                    path: path.clone(),
                })
            }
        }
    }

    /// Sends a single formatted RFC 3164 syslog datagram non-blockingly.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if the underlying socket transmission fails.
    pub async fn send(&self, payload: &[u8]) -> Result<(), std::io::Error> {
        match self {
            Self::Udp { socket, addr } => {
                let _ = socket.send_to(payload, *addr).await?;
                Ok(())
            }
            Self::Unix { socket, path } => {
                let _ = socket.send_to(payload, path).await?;
                Ok(())
            }
        }
    }
}

/// Non-blocking synchronous syslog datagram sender used by [`crate::error_log::ErrorLogMakeWriter`].
///
/// Fork-safe (no background threads) and configures `set_nonblocking(true)` so `tracing` events
/// never block Tokio worker threads even if the syslog receiver is slow or absent.
#[derive(Debug)]
pub enum SyncSyslogSender {
    /// Non-blocking `std::net::UdpSocket`.
    Udp {
        socket: std::net::UdpSocket,
        addr: SocketAddr,
    },
    /// Non-blocking `std::os::unix::net::UnixDatagram`.
    Unix {
        socket: std::os::unix::net::UnixDatagram,
        path: PathBuf,
    },
}

impl SyncSyslogSender {
    /// Opens an unbound non-blocking UDP or Unix datagram socket targeting `server`.
    ///
    /// Never creates files on disk.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if hostname resolution or socket creation fails.
    pub fn open(server: &SyslogServer) -> Result<Self, TelemetryError> {
        match server {
            SyslogServer::Udp { host, port } => {
                let addr = (host.as_str(), *port)
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(|| {
                        TelemetryError::Io(std::io::Error::new(
                            std::io::ErrorKind::AddrNotAvailable,
                            format!("syslog host '{host}:{port}' resolved to no addresses"),
                        ))
                    })?;
                let bind_addr = match addr {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let socket = std::net::UdpSocket::bind(bind_addr)?;
                socket.set_nonblocking(true)?;
                Ok(Self::Udp { socket, addr })
            }
            SyslogServer::Unix(path) => {
                let socket = std::os::unix::net::UnixDatagram::unbound()?;
                socket.set_nonblocking(true)?;
                Ok(Self::Unix {
                    socket,
                    path: path.clone(),
                })
            }
        }
    }

    /// Attempts a non-blocking datagram send, silently ignoring `WouldBlock`.
    pub fn try_send(&self, payload: &[u8]) -> Result<(), std::io::Error> {
        let res = match self {
            Self::Udp { socket, addr } => socket.send_to(payload, *addr),
            Self::Unix { socket, path } => socket.send_to(payload, path),
        };
        match res {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(err) => Err(err),
        }
    }
}
