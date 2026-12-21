//! Multi-node cluster state synchronization (`POST /v1/cluster/sync`, `GET /v1/cluster/state`)
//! authenticated with RFC 2104 HMAC-SHA256, bounded replay-window timestamp checks, and
//! `subtle::ConstantTimeEq` tag verification.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use axum::http::{HeaderMap, Method, Request};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use nginora_config::SecretString;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use subtle::{Choice, ConstantTimeEq};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_openssl::SslStream;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::coordinator::ControlPlaneCoordinator;
use crate::error::AdminError;
use crate::models::{
    ClusterPeerSyncResult, ClusterStateResponse, ClusterSyncRequest, ClusterSyncSummary,
};
use crate::sha256;

/// Header carrying the sender's Unix epoch timestamp (ASCII seconds).
pub const CLUSTER_TIMESTAMP_HEADER: &str = "x-nginora-cluster-timestamp";

/// Header carrying the lowercase hex HMAC-SHA256 signature over the canonical request.
pub const CLUSTER_SIGNATURE_HEADER: &str = "x-nginora-cluster-signature";

/// Header carrying a per-request 128-bit hex CSPRNG nonce (`NGN-AUDIT-030`).
pub const CLUSTER_NONCE_HEADER: &str = "x-nginora-cluster-nonce";

/// Default bounded replay window (`±60` seconds) for `x-nginora-cluster-timestamp`.
pub const CLUSTER_REPLAY_WINDOW_SECS: u64 = 60;

/// Hard cap on entries retained inside [`ClusterReplayCache`].
const MAX_CLUSTER_REPLAY_ENTRIES: usize = 8192;

/// Bounded replay cache tracking seen cluster request nonces / signed digests within the replay
/// window (`NGN-AUDIT-030`).
#[derive(Debug, Default)]
pub struct ClusterReplayCache {
    seen: Mutex<HashMap<String, u64>>,
}

impl ClusterReplayCache {
    /// Creates an empty [`ClusterReplayCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks and inserts `key` at `ts_secs`, rejecting duplicates seen within `window_secs`.
    pub fn check_and_record(
        &self,
        key: String,
        ts_secs: u64,
        now_secs: u64,
        window_secs: u64,
    ) -> Result<(), AdminError> {
        let Ok(mut guard) = self.seen.lock() else {
            return Err(AdminError::internal("cluster replay cache lock poisoned"));
        };
        guard.retain(|_, seen_ts| now_secs.abs_diff(*seen_ts) <= window_secs);
        if guard.contains_key(&key) {
            return Err(AdminError::unauthorized(
                "replayed cluster sync request rejected",
            ));
        }
        if guard.len() >= MAX_CLUSTER_REPLAY_ENTRIES {
            return Err(AdminError::rate_limited(
                "cluster replay protection is at capacity; retry after the replay window",
                window_secs.max(1),
            ));
        }
        guard.insert(key, ts_secs);
        Ok(())
    }
}

/// Maximum accepted response body (`1 MiB`) from a peer cluster node.
const MAX_CLUSTER_RESPONSE_BYTES: usize = 1024 * 1024;

/// Default connect/request timeout for peer cluster HTTP calls.
const DEFAULT_CLUSTER_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Computes RFC 2104 HMAC-SHA256 using hardware-accelerated `sha2::Sha256` with `Zeroizing` key pads.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;

    let mut normalized_key = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let hashed = sha256::digest(key);
        if let Some(dst) = normalized_key.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = normalized_key.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for (idx, &kb) in normalized_key.iter().enumerate() {
        if let Some(ip) = ipad.get_mut(idx) {
            *ip ^= kb;
        }
        if let Some(op) = opad.get_mut(idx) {
            *op ^= kb;
        }
    }

    let mut inner_buf = Zeroizing::new(Vec::with_capacity(BLOCK_LEN + message.len()));
    inner_buf.extend_from_slice(&*ipad);
    inner_buf.extend_from_slice(message);
    let inner_hash = Zeroizing::new(sha256::digest(&inner_buf));

    let mut outer_buf = Zeroizing::new(Vec::with_capacity(BLOCK_LEN + 32));
    outer_buf.extend_from_slice(&*opad);
    outer_buf.extend_from_slice(&*inner_hash);
    sha256::digest(&outer_buf)
}

/// Computes the canonical cluster HMAC-SHA256 hex signature for `(timestamp_secs, method, path, body)`.
///
/// Canonical message format:
/// `"{timestamp_secs}\n{METHOD}\n{path}\n{body_sha256_hex}"`
#[must_use]
pub fn compute_cluster_signature(
    secret: &SecretString,
    timestamp_secs: u64,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    let mac = compute_cluster_mac(secret, timestamp_secs, None, method, path, body);
    encode_hex_32(&mac)
}

/// Computes the canonical cluster HMAC-SHA256 hex signature bound to an explicit request `nonce`
/// (`"{timestamp_secs}\n{nonce}\n{METHOD}\n{path}\n{body_sha256_hex}"`).
#[must_use]
pub fn compute_cluster_signature_with_nonce(
    secret: &SecretString,
    timestamp_secs: u64,
    nonce: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    let mac = compute_cluster_mac(secret, timestamp_secs, Some(nonce), method, path, body);
    encode_hex_32(&mac)
}

fn compute_cluster_mac(
    secret: &SecretString,
    timestamp_secs: u64,
    nonce: Option<&str>,
    method: &str,
    path: &str,
    body: &[u8],
) -> [u8; 32] {
    let body_hash_hex = sha256::digest_hex(body);
    let canonical = match nonce {
        Some(n) => format!(
            "{timestamp_secs}\n{n}\n{}\n{path}\n{body_hash_hex}",
            method.to_ascii_uppercase()
        ),
        None => format!(
            "{timestamp_secs}\n{}\n{path}\n{body_hash_hex}",
            method.to_ascii_uppercase()
        ),
    };
    hmac_sha256(secret.expose().as_bytes(), canonical.as_bytes())
}

/// Verifies `x-nginora-cluster-timestamp` (within `±max_skew_secs` of `now_secs`) and
/// `x-nginora-cluster-signature` via constant-time [`subtle::ConstantTimeEq`].
///
/// Fails closed (`401 Unauthorized`) on empty cluster secrets, malformed/missing headers,
/// expired/future timestamps outside the replay window, or HMAC mismatch.
pub fn verify_cluster_signature(
    secret: Option<&SecretString>,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    now_secs: u64,
    max_skew_secs: u64,
) -> Result<u64, AdminError> {
    verify_cluster_signature_with_cache(
        secret,
        headers,
        method,
        path,
        body,
        (now_secs, max_skew_secs),
        None,
    )
}

/// Verifies cluster HMAC authentication and records/rejects replays in `replay_cache`
/// (`NGN-AUDIT-030`). `window` is `(now_secs, max_skew_secs)`.
pub fn verify_cluster_signature_with_cache(
    secret: Option<&SecretString>,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    window: (u64, u64),
    replay_cache: Option<&ClusterReplayCache>,
) -> Result<u64, AdminError> {
    let (now_secs, max_skew_secs) = window;
    let secret = secret.ok_or_else(|| {
        AdminError::unauthorized("cluster synchronization secret is not configured")
    })?;
    if secret.expose().trim().is_empty() {
        return Err(AdminError::unauthorized(
            "cluster synchronization secret must be non-empty",
        ));
    }

    let ts_raw = headers
        .get(CLUSTER_TIMESTAMP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| AdminError::unauthorized("missing x-nginora-cluster-timestamp header"))?;
    let ts_secs = ts_raw
        .parse::<u64>()
        .map_err(|_| AdminError::unauthorized("invalid x-nginora-cluster-timestamp header"))?;

    if now_secs.abs_diff(ts_secs) > max_skew_secs {
        return Err(AdminError::unauthorized(
            "cluster sync timestamp outside bounded replay window",
        ));
    }

    let nonce = match headers.get(CLUSTER_NONCE_HEADER) {
        Some(raw_val) => {
            let s = raw_val
                .to_str()
                .map_err(|_| AdminError::unauthorized("invalid x-nginora-cluster-nonce header"))?
                .trim();
            if s.len() < 8
                || s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(AdminError::unauthorized(
                    "malformed x-nginora-cluster-nonce header",
                ));
            }
            Some(s)
        }
        None => None,
    };

    let sig_raw = headers
        .get(CLUSTER_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| AdminError::unauthorized("missing x-nginora-cluster-signature header"))?;
    let sig_hex = sig_raw.strip_prefix("sha256=").unwrap_or(sig_raw);

    let expected_mac = compute_cluster_mac(secret, ts_secs, nonce, method, path, body);
    let (candidate_mac, valid_hex) = decode_hex_32_constant_shape(sig_hex);
    let mac_matches = expected_mac.ct_eq(&candidate_mac) & Choice::from(u8::from(valid_hex));

    if !bool::from(mac_matches) {
        return Err(AdminError::unauthorized(
            "invalid x-nginora-cluster-signature HMAC",
        ));
    }

    if let Some(cache) = replay_cache {
        let replay_key = match nonce {
            Some(n) => format!("nonce:{n}"),
            None => format!("mac:{ts_secs}:{}", sig_hex.to_ascii_lowercase()),
        };
        cache.check_and_record(replay_key, ts_secs, now_secs, max_skew_secs)?;
    }

    Ok(ts_secs)
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let Some(&c) = HEX.get(hi) {
            out.push(char::from(c));
        }
        if let Some(&c) = HEX.get(lo) {
            out.push(char::from(c));
        }
    }
    out
}

fn decode_hex_32_constant_shape(hex_str: &str) -> ([u8; 32], bool) {
    let mut out = [0u8; 32];
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return (out, false);
    }
    let mut all_ok = true;
    for (idx, dst) in out.iter_mut().enumerate() {
        let Some(&hi_b) = bytes.get(idx * 2) else {
            return (out, false);
        };
        let Some(&lo_b) = bytes.get(idx * 2 + 1) else {
            return (out, false);
        };
        match (decode_hex_nibble(hi_b), decode_hex_nibble(lo_b)) {
            (Some(hi), Some(lo)) => *dst = (hi << 4) | lo,
            _ => {
                all_ok = false;
            }
        }
    }
    (out, all_ok)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Asynchronous multi-node cluster state synchronization client.
///
/// Periodically replicates dynamic WAF IP bans (with expiration timestamps), runtime overlay
/// state/epoch, and ACME HTTP-01 challenge tokens to peer URLs configured in `cluster {}`.
#[derive(Clone)]
pub struct ClusterSyncClient {
    coordinator: Arc<ControlPlaneCoordinator>,
    node_id: String,
    http_timeout: Duration,
    allow_insecure_tls: bool,
}

impl ClusterSyncClient {
    /// Creates a new [`ClusterSyncClient`] bound to `coordinator`.
    #[must_use]
    pub fn new(coordinator: Arc<ControlPlaneCoordinator>) -> Self {
        let mut rand_suffix = [0u8; 4];
        let _ = getrandom::fill(&mut rand_suffix);
        let mut hex_id = String::with_capacity(8);
        for b in rand_suffix {
            let _ = write!(hex_id, "{b:02x}");
        }
        Self {
            coordinator,
            node_id: format!("node-{}-{hex_id}", std::process::id()),
            http_timeout: DEFAULT_CLUSTER_HTTP_TIMEOUT,
            allow_insecure_tls: false,
        }
    }

    /// Overrides the logical node identifier included in sync payloads.
    #[must_use]
    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = node_id.into();
        self
    }

    /// Overrides the per-peer HTTP request timeout.
    #[must_use]
    pub const fn with_http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Enables unverified peer TLS certificates for ephemeral self-signed test environments.
    #[must_use]
    pub const fn with_allow_insecure_tls(mut self, allow: bool) -> Self {
        self.allow_insecure_tls = allow;
        self
    }

    /// Returns this client's logical node identifier.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Pushes current local cluster state (`overlay` + `acme_http01` tokens) once to every
    /// configured peer in `nginora_config::ClusterConfig::nodes`.
    pub async fn sync_once(&self) -> ClusterSyncSummary {
        let snap = self.coordinator.current_snapshot();
        let Some(cluster_cfg) = snap.config.cluster.as_ref() else {
            return ClusterSyncSummary::default();
        };
        if cluster_cfg.nodes.is_empty() {
            return ClusterSyncSummary::default();
        }
        let Some(secret) = cluster_cfg.secret.as_ref() else {
            let results: Vec<ClusterPeerSyncResult> = cluster_cfg
                .nodes
                .iter()
                .map(|url| ClusterPeerSyncResult {
                    peer_url: url.clone(),
                    ok: false,
                    status: None,
                    error: Some("cluster.secret is not configured".to_owned()),
                })
                .collect();
            let summary = ClusterSyncSummary {
                attempted: results.len(),
                succeeded: 0,
                failed: results.len(),
                results,
            };
            self.coordinator.record_cluster_sync_result(&summary);
            return summary;
        };

        let payload = self
            .coordinator
            .build_cluster_sync_payload(&self.node_id)
            .await;
        let body_bytes = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(err) => {
                let results: Vec<ClusterPeerSyncResult> = cluster_cfg
                    .nodes
                    .iter()
                    .map(|url| ClusterPeerSyncResult {
                        peer_url: url.clone(),
                        ok: false,
                        status: None,
                        error: Some(format!("failed to serialize cluster payload: {err}")),
                    })
                    .collect();
                let summary = ClusterSyncSummary {
                    attempted: results.len(),
                    succeeded: 0,
                    failed: results.len(),
                    results,
                };
                self.coordinator.record_cluster_sync_result(&summary);
                return summary;
            }
        };

        let own_listen = self.coordinator.admin_config().listen.clone();
        let mut results = Vec::with_capacity(cluster_cfg.nodes.len());

        for peer_url in &cluster_cfg.nodes {
            if is_self_peer_url(peer_url, &own_listen) {
                continue;
            }
            let outcome = self.push_to_peer(peer_url, secret, &body_bytes).await;
            results.push(outcome);
        }

        let succeeded = results.iter().filter(|r| r.ok).count();
        let attempted = results.len();
        let summary = ClusterSyncSummary {
            attempted,
            succeeded,
            failed: attempted.saturating_sub(succeeded),
            results,
        };
        self.coordinator.record_cluster_sync_result(&summary);
        summary
    }

    /// Pulls and applies state from a peer via signed `GET /v1/cluster/state`.
    pub async fn pull_peer_state(
        &self,
        peer_url: &str,
    ) -> Result<ClusterStateResponse, AdminError> {
        let snap = self.coordinator.current_snapshot();
        let secret = snap
            .config
            .cluster
            .as_ref()
            .and_then(|c| c.secret.as_ref())
            .ok_or_else(|| {
                AdminError::validation(
                    "NGN-E0103",
                    "cluster.secret is required to pull peer state",
                    Vec::new(),
                )
            })?;

        let endpoint = parse_peer_endpoint(peer_url)?;
        let req_path = join_base_path(&endpoint.base_path, "/v1/cluster/state");
        let ts = now_unix_secs();
        let nonce = generate_cluster_nonce();
        let sig = compute_cluster_signature_with_nonce(secret, ts, &nonce, "GET", &req_path, b"");

        let (status, resp_body) = execute_peer_http(PeerHttpRequest {
            endpoint: &endpoint,
            method: Method::GET,
            path: &req_path,
            timestamp_secs: ts,
            nonce: &nonce,
            signature_hex: &sig,
            body: Vec::new(),
            timeout: self.http_timeout,
            allow_insecure_tls: self.allow_insecure_tls,
        })
        .await?;

        if !(200..300).contains(&status) {
            return Err(AdminError::internal(format!(
                "peer '{peer_url}' returned HTTP {status} on GET /v1/cluster/state"
            )));
        }

        let state_resp: ClusterStateResponse =
            serde_json::from_slice(&resp_body).map_err(|err| {
                AdminError::internal(format!(
                    "invalid cluster state JSON from '{peer_url}': {err}"
                ))
            })?;

        let sync_req = ClusterSyncRequest {
            node_id: state_resp.node_id.clone(),
            sent_at_unix: ts,
            snapshot_epoch: state_resp.snapshot_epoch,
            overlay_revision: state_resp.overlay_revision,
            overlay: state_resp.overlay.clone(),
            ban_created_at: state_resp.ban_created_at.clone(),
            revoked_bans: state_resp.revoked_bans.clone(),
            acme_http01_tokens: state_resp.acme_http01_tokens.clone(),
            revoked_acme_tokens: state_resp.revoked_acme_tokens.clone(),
        };
        let _ = self.coordinator.apply_cluster_sync(sync_req).await?;
        Ok(state_resp)
    }

    /// Spawns the periodic background cluster synchronization runner until `shutdown` signals `true`.
    #[must_use]
    pub fn spawn(self, mut shutdown: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let interval = self
                    .coordinator
                    .current_snapshot()
                    .config
                    .cluster
                    .as_ref()
                    .map(|c| c.sync_interval.as_duration())
                    .unwrap_or(Duration::from_secs(5))
                    .max(Duration::from_millis(100));

                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(interval) => {
                        let summary = self.sync_once().await;
                        if summary.failed > 0 {
                            warn!(
                                attempted = summary.attempted,
                                succeeded = summary.succeeded,
                                failed = summary.failed,
                                "cluster state sync completed with peer errors"
                            );
                        } else if summary.attempted > 0 {
                            debug!(
                                attempted = summary.attempted,
                                "cluster state sync succeeded across all peers"
                            );
                        }
                    }
                }
            }
        })
    }

    async fn push_to_peer(
        &self,
        peer_url: &str,
        secret: &SecretString,
        body_bytes: &[u8],
    ) -> ClusterPeerSyncResult {
        let endpoint = match parse_peer_endpoint(peer_url) {
            Ok(ep) => ep,
            Err(err) => {
                return ClusterPeerSyncResult {
                    peer_url: peer_url.to_owned(),
                    ok: false,
                    status: None,
                    error: Some(err.to_string()),
                };
            }
        };

        let req_path = join_base_path(&endpoint.base_path, "/v1/cluster/sync");
        let ts = now_unix_secs();
        let nonce = generate_cluster_nonce();
        let sig =
            compute_cluster_signature_with_nonce(secret, ts, &nonce, "POST", &req_path, body_bytes);

        match execute_peer_http(PeerHttpRequest {
            endpoint: &endpoint,
            method: Method::POST,
            path: &req_path,
            timestamp_secs: ts,
            nonce: &nonce,
            signature_hex: &sig,
            body: body_bytes.to_vec(),
            timeout: self.http_timeout,
            allow_insecure_tls: self.allow_insecure_tls,
        })
        .await
        {
            Ok((status, resp_body)) => {
                if (200..300).contains(&status) {
                    ClusterPeerSyncResult {
                        peer_url: peer_url.to_owned(),
                        ok: true,
                        status: Some(status),
                        error: None,
                    }
                } else {
                    let snippet = String::from_utf8_lossy(&resp_body);
                    ClusterPeerSyncResult {
                        peer_url: peer_url.to_owned(),
                        ok: false,
                        status: Some(status),
                        error: Some(format!("HTTP {status}: {snippet}")),
                    }
                }
            }
            Err(err) => ClusterPeerSyncResult {
                peer_url: peer_url.to_owned(),
                ok: false,
                status: None,
                error: Some(err.to_string()),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedPeerEndpoint {
    pub is_tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
    pub is_explicit_loopback: bool,
}

fn is_forbidden_cluster_ip(ip: IpAddr, allow_explicit_loopback: bool) -> bool {
    let canonical = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };
    match canonical {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return !allow_explicit_loopback;
            }
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return !allow_explicit_loopback;
            }
            let first_seg = v6.segments().first().copied().unwrap_or(0);
            let is_link_local = (first_seg & 0xffc0) == 0xfe80;
            v6.is_unspecified() || v6.is_multicast() || is_link_local
        }
    }
}

/// Validates and parses a cluster peer URL (`NGN-AUDIT-056`):
/// - Enforces `https://` for non-loopback peers (`http://` allowed ONLY for `localhost`/`127.0.0.1`/`[::1]`)
/// - Rejects `?` query strings, `#` fragments, `@` userinfo, control/whitespace chars, port `0`
/// - Rejects metadata/link-local/unspecified/multicast/broadcast IPs and `metadata*`/`.local` hostnames.
pub(crate) fn parse_peer_endpoint(raw_url: &str) -> Result<ParsedPeerEndpoint, AdminError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AdminError::bad_request(
            "cluster peer URL must not be empty or contain whitespace/control characters",
        ));
    }

    let (is_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(AdminError::bad_request(format!(
            "invalid cluster peer URL '{raw_url}': expected http:// or https://"
        )));
    };

    if rest.contains('?') || rest.contains('#') {
        return Err(AdminError::bad_request(format!(
            "cluster peer URL '{raw_url}' must not contain query `?` or fragment `#`"
        )));
    }

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (
            rest.get(..idx).unwrap_or(rest),
            rest.get(idx..).unwrap_or(""),
        ),
        None => (rest, ""),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(AdminError::bad_request(format!(
            "invalid cluster peer URL authority in '{raw_url}'"
        )));
    }

    let default_port = if is_tls { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (v6, after) = bracketed.split_once(']').ok_or_else(|| {
            AdminError::bad_request(format!("invalid IPv6 host in cluster peer URL '{raw_url}'"))
        })?;
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().map_err(|_| {
                AdminError::bad_request(format!("invalid port in cluster peer URL '{raw_url}'"))
            })?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(AdminError::bad_request(format!(
                "invalid authority in cluster peer URL '{raw_url}'"
            )));
        };
        (v6.to_owned(), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(AdminError::bad_request(format!(
                "IPv6 literal in cluster peer URL '{raw_url}' must use `[...]`"
            )));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            AdminError::bad_request(format!("invalid port in cluster peer URL '{raw_url}'"))
        })?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };

    if port == 0 {
        return Err(AdminError::bad_request(format!(
            "port 0 is forbidden in cluster peer URL '{raw_url}'"
        )));
    }

    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host == "metadata.google.internal"
        || lower_host == "metadata"
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".localhost")
    {
        return Err(AdminError::bad_request(format!(
            "forbidden host in cluster peer URL '{raw_url}'"
        )));
    }

    let is_explicit_loopback = lower_host == "localhost"
        || lower_host.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        });

    if !is_tls && !is_explicit_loopback {
        return Err(AdminError::bad_request(format!(
            "cluster peer URL '{raw_url}' must use `https://` for non-loopback hosts"
        )));
    }

    if let Ok(ip) = lower_host.parse::<IpAddr>()
        && is_forbidden_cluster_ip(ip, true)
    {
        return Err(AdminError::bad_request(format!(
            "cluster peer IP '{ip}' is forbidden by SSRF policy"
        )));
    }

    Ok(ParsedPeerEndpoint {
        is_tls,
        host: lower_host,
        port,
        host_header: authority.to_owned(),
        base_path: base_path.trim_end_matches('/').to_owned(),
        is_explicit_loopback,
    })
}

fn join_base_path(base_path: &str, suffix: &str) -> String {
    if base_path.is_empty() {
        suffix.to_owned()
    } else {
        format!("{base_path}{suffix}")
    }
}

fn is_self_peer_url(peer_url: &str, own_listen: &str) -> bool {
    let Ok(ep) = parse_peer_endpoint(peer_url) else {
        return false;
    };
    let normalized_listen = own_listen.trim();
    if normalized_listen.starts_with("unix:") {
        return false;
    }
    let peer_authority = if ep.host.contains(':') {
        format!("[{}]:{}", ep.host, ep.port)
    } else {
        format!("{}:{}", ep.host, ep.port)
    };
    peer_authority.eq_ignore_ascii_case(normalized_listen)
}

struct PeerHttpRequest<'a> {
    endpoint: &'a ParsedPeerEndpoint,
    method: Method,
    path: &'a str,
    timestamp_secs: u64,
    nonce: &'a str,
    signature_hex: &'a str,
    body: Vec<u8>,
    timeout: Duration,
    allow_insecure_tls: bool,
}

fn generate_cluster_nonce() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::fill(&mut bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in &bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

async fn execute_peer_http(params: PeerHttpRequest<'_>) -> Result<(u16, Vec<u8>), AdminError> {
    let PeerHttpRequest {
        endpoint,
        method,
        path,
        timestamp_secs,
        nonce,
        signature_hex,
        body,
        timeout,
        allow_insecure_tls,
    } = params;
    let pinned_addr: SocketAddr = if let Ok(ip) = endpoint.host.parse::<IpAddr>() {
        if is_forbidden_cluster_ip(ip, endpoint.is_explicit_loopback) {
            return Err(AdminError::bad_request(format!(
                "cluster peer IP '{ip}' is forbidden by SSRF policy"
            )));
        }
        SocketAddr::new(ip, endpoint.port)
    } else {
        let resolved: Vec<SocketAddr> =
            tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
                .await
                .map_err(|err| {
                    AdminError::internal(format!(
                        "cluster peer DNS resolution failed ({}): {err}",
                        endpoint.host
                    ))
                })?
                .collect();
        let mut valid_addr: Option<SocketAddr> = None;
        for addr in resolved {
            if is_forbidden_cluster_ip(addr.ip(), endpoint.is_explicit_loopback) {
                return Err(AdminError::bad_request(format!(
                    "cluster peer host '{}' resolved to forbidden SSRF IP '{}'",
                    endpoint.host,
                    addr.ip()
                )));
            }
            if valid_addr.is_none() {
                valid_addr = Some(addr);
            }
        }
        valid_addr.ok_or_else(|| {
            AdminError::internal(format!(
                "cluster peer host '{}' resolved to zero IP addresses",
                endpoint.host
            ))
        })?
    };

    let tcp = tokio::time::timeout(timeout, TcpStream::connect(pinned_addr))
        .await
        .map_err(|_| AdminError::internal(format!("cluster peer connect timeout: {pinned_addr}")))?
        .map_err(|err| {
            AdminError::internal(format!(
                "cluster peer connect failed ({pinned_addr}): {err}"
            ))
        })?;

    let mut req_builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, &endpoint.host_header)
        .header(CLUSTER_TIMESTAMP_HEADER, timestamp_secs.to_string())
        .header(CLUSTER_NONCE_HEADER, nonce)
        .header(CLUSTER_SIGNATURE_HEADER, signature_hex)
        .header("x-nginora-admin", "cluster-sync");

    let req_body = if body.is_empty() {
        Body::empty()
    } else {
        req_builder = req_builder
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, body.len().to_string());
        Body::from(body)
    };

    let req = req_builder
        .body(req_body)
        .map_err(|err| AdminError::internal(format!("failed to build cluster request: {err}")))?;

    if endpoint.is_tls {
        let mut conn_builder = SslConnector::builder(SslMethod::tls_client()).map_err(|err| {
            AdminError::internal(format!("failed to create cluster TLS connector: {err}"))
        })?;
        if allow_insecure_tls {
            conn_builder.set_verify(SslVerifyMode::NONE);
        } else {
            conn_builder.set_verify(SslVerifyMode::PEER);
            conn_builder.set_default_verify_paths().map_err(|err| {
                AdminError::internal(format!("failed to load system CA bundle: {err}"))
            })?;
        }
        let connector = conn_builder.build();
        let ssl = connector
            .configure()
            .and_then(|c| c.into_ssl(&endpoint.host))
            .map_err(|err| {
                AdminError::internal(format!("cluster TLS SNI configuration failed: {err}"))
            })?;
        let mut tls_stream = SslStream::new(ssl, tcp).map_err(|err| {
            AdminError::internal(format!("failed to initialize cluster SslStream: {err}"))
        })?;
        tokio::time::timeout(timeout, std::pin::Pin::new(&mut tls_stream).connect())
            .await
            .map_err(|_| AdminError::internal("cluster peer TLS handshake timed out"))?
            .map_err(|err| {
                AdminError::internal(format!("cluster peer TLS handshake failed: {err}"))
            })?;

        send_http1_over_io(tls_stream, req, timeout).await
    } else {
        send_http1_over_io(tcp, req, timeout).await
    }
}

async fn send_http1_over_io<S>(
    io: S,
    req: Request<Body>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), AdminError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = tokio::time::timeout(timeout, http1::handshake(TokioIo::new(io)))
        .await
        .map_err(|_| AdminError::internal("cluster peer HTTP handshake timed out"))?
        .map_err(|err| {
            AdminError::internal(format!("cluster peer HTTP handshake failed: {err}"))
        })?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = tokio::time::timeout(timeout, sender.send_request(req))
        .await
        .map_err(|_| AdminError::internal("cluster peer HTTP request timed out"))?
        .map_err(|err| AdminError::internal(format!("cluster peer HTTP request failed: {err}")))?;

    let status = resp.status().as_u16();
    let bytes = tokio::time::timeout(
        timeout,
        to_bytes(Body::new(resp.into_body()), MAX_CLUSTER_RESPONSE_BYTES),
    )
    .await
    .map_err(|_| AdminError::internal("cluster peer response read timed out"))?
    .map_err(|err| AdminError::internal(format!("cluster peer response read failed: {err}")))?
    .to_vec();

    Ok((status, bytes))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_vectors() {
        // Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        assert_eq!(
            encode_hex_32(&hmac_sha256(&key1, data1)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // Test Case 2
        let key2 = b"Jefe";
        let data2 = b"what do ya want for nothing?";
        assert_eq!(
            encode_hex_32(&hmac_sha256(key2, data2)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Test Case 6 (key > 64 bytes -> hashed first)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            encode_hex_32(&hmac_sha256(&key6, data6)),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn cluster_signature_verifies_and_rejects_replay_and_tampering() {
        let secret = SecretString::new("super-shared-cluster-secret");
        let now = 1_765_000_000_u64;
        let body = br#"{"node_id":"a"}"#;
        let sig = compute_cluster_signature(&secret, now, "POST", "/v1/cluster/sync", body);

        let mut headers = HeaderMap::new();
        if let Ok(v) = now.to_string().parse() {
            headers.insert(CLUSTER_TIMESTAMP_HEADER, v);
        }
        if let Ok(v) = sig.parse() {
            headers.insert(CLUSTER_SIGNATURE_HEADER, v);
        }

        assert!(
            verify_cluster_signature(
                Some(&secret),
                &headers,
                "POST",
                "/v1/cluster/sync",
                body,
                now + 5,
                CLUSTER_REPLAY_WINDOW_SECS,
            )
            .is_ok()
        );

        // Replay outside window (expired)
        assert!(
            verify_cluster_signature(
                Some(&secret),
                &headers,
                "POST",
                "/v1/cluster/sync",
                body,
                now + CLUSTER_REPLAY_WINDOW_SECS + 1,
                CLUSTER_REPLAY_WINDOW_SECS,
            )
            .is_err()
        );

        // Future timestamp outside window
        assert!(
            verify_cluster_signature(
                Some(&secret),
                &headers,
                "POST",
                "/v1/cluster/sync",
                body,
                now - CLUSTER_REPLAY_WINDOW_SECS - 1,
                CLUSTER_REPLAY_WINDOW_SECS,
            )
            .is_err()
        );

        // Body tampered
        assert!(
            verify_cluster_signature(
                Some(&secret),
                &headers,
                "POST",
                "/v1/cluster/sync",
                br#"{"node_id":"b"}"#,
                now,
                CLUSTER_REPLAY_WINDOW_SECS,
            )
            .is_err()
        );

        // Wrong secret
        let wrong = SecretString::new("wrong-secret");
        assert!(
            verify_cluster_signature(
                Some(&wrong),
                &headers,
                "POST",
                "/v1/cluster/sync",
                body,
                now,
                CLUSTER_REPLAY_WINDOW_SECS,
            )
            .is_err()
        );
    }

    #[test]
    fn replay_cache_saturation_never_evicts_live_nonce() {
        let cache = ClusterReplayCache::new();
        for idx in 0..MAX_CLUSTER_REPLAY_ENTRIES {
            assert!(
                cache
                    .check_and_record(format!("nonce-{idx}"), 100, 100, 60)
                    .is_ok()
            );
        }
        assert!(
            cache
                .check_and_record("nonce-overflow".to_owned(), 100, 100, 60)
                .is_err()
        );
        assert!(
            cache
                .check_and_record("nonce-0".to_owned(), 100, 100, 60)
                .is_err()
        );
        assert!(
            cache
                .check_and_record("nonce-after-expiry".to_owned(), 100, 161, 60)
                .is_ok()
        );
    }
}
