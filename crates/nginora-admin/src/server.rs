//! Axum Control Plane HTTP server over Unix Domain Socket (`SO_PEERCRED` / `LOCAL_PEERCRED`,
//! atomic staging `0660` + `group` `chown`) and optional TLS 1.2+ / mTLS / Bearer TCP listener,
//! plus isolated 2-thread Tokio runtime launcher (`NGN-SEC-001`, `NGN-SEC-033`, `NGN-SEC-039`, `NGN-SEC-075`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use nginora_config::AdminApiConfig;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{Ssl, SslAcceptor, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::{X509, X509NameRef, X509VerifyResult};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Semaphore, watch};
use tokio_openssl::SslStream;
use tower::ServiceExt;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use crate::auth::{AuthConfig, ClientCertIdentity, ConnectionPeer, UnixPeerCredInfo};
use crate::cluster::ClusterSyncClient;
use crate::coordinator::ControlPlaneCoordinator;
use crate::error::AdminError;
use crate::routes::build_router;

/// Maximum concurrent active Control Plane HTTP connections (`NGN-SEC-039`).
pub const MAX_CONCURRENT_ADMIN_CONNECTIONS: usize = 128;

/// HTTP/1.1 header read and TLS handshake timeout (`10s`, `NGN-SEC-039`).
pub const ADMIN_HEADER_AND_TLS_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent HTTP/2 streams per Control Plane connection (`NGN-SEC-039`).
pub const ADMIN_HTTP2_MAX_CONCURRENT_STREAMS: u32 = 64;

/// Maximum concurrent active Control Plane connections from a single peer IP (`NGN-AUDIT-052`).
pub const MAX_ADMIN_CONNS_PER_IP: usize = 32;

/// Connection idle and slow-body I/O timeout (`30s`, `NGN-AUDIT-052`).
pub const ADMIN_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Parsed bind target for [`AdminServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminBindTarget {
    /// Local Unix Domain Socket (default: `/run/nginora/admin.sock`).
    UnixSocket {
        /// Filesystem socket path.
        path: PathBuf,
        /// Socket permissions mode (default `0o660`).
        mode: u32,
    },
    /// TCP socket address (plaintext restricted strictly to loopback unless `ssl == true`).
    Tcp {
        /// Local socket address to bind.
        addr: SocketAddr,
        /// Whether TLS termination is configured.
        ssl: bool,
    },
}

impl AdminBindTarget {
    /// Parses `admin_api.listen`, normalizes `localhost:<port>` -> `127.0.0.1:<port>` (`NGN-SEC-075`),
    /// and enforces `NGN-E0140` (non-loopback plaintext HTTP forbidden).
    pub fn from_config(listen: &str, mode: Option<u32>, ssl: bool) -> Result<Self, AdminError> {
        let trimmed_listen = listen.trim();
        if let Some(sock) = trimmed_listen.strip_prefix("unix:") {
            let trimmed = sock.trim();
            if trimmed.is_empty() {
                return Err(AdminError::validation(
                    "NGN-E0103",
                    "admin_api unix socket path must be non-empty",
                    Vec::new(),
                ));
            }
            let resolved_mode = mode.unwrap_or(0o660);
            if resolved_mode > 0o777 || (resolved_mode & 0o007) != 0 {
                return Err(AdminError::validation(
                    "NGN-E0103",
                    format!(
                        "admin_api unix socket mode {resolved_mode:#o} must not exceed 0777 or grant world permissions (mode & 0o007 != 0)"
                    ),
                    Vec::new(),
                ));
            }
            return Ok(Self::UnixSocket {
                path: PathBuf::from(trimmed),
                mode: resolved_mode,
            });
        }

        // NGN-SEC-075: Normalize `localhost:<port>` consistently with `nginora-config`'s `is_loopback_listen_addr`.
        let normalized = if let Some(port_str) = trimmed_listen.strip_prefix("localhost:") {
            format!("127.0.0.1:{port_str}")
        } else {
            trimmed_listen.to_owned()
        };

        let addr: SocketAddr = normalized.parse().map_err(|err| {
            AdminError::validation(
                "NGN-E0103",
                format!("invalid admin_api listen address '{listen}': {err}"),
                Vec::new(),
            )
        })?;

        if !ssl && !addr.ip().is_loopback() {
            return Err(AdminError::validation(
                "NGN-E0140",
                format!(
                    "binding plaintext admin_api listener on non-loopback address '{addr}' is forbidden; enable TLS + mTLS/Bearer or bind to unix:/run/nginora/admin.sock"
                ),
                Vec::new(),
            ));
        }

        Ok(Self::Tcp { addr, ssl })
    }
}

/// Handle controlling a running [`AdminServer`] (graceful shutdown and bound address lookup).
#[derive(Debug)]
pub struct AdminServerHandle {
    shutdown_tx: watch::Sender<bool>,
    bound_unix_path: Option<PathBuf>,
    bound_tcp_addr: Option<SocketAddr>,
}

impl AdminServerHandle {
    /// Returns the bound Unix socket path, if running over UDS.
    #[must_use]
    pub fn unix_path(&self) -> Option<&Path> {
        self.bound_unix_path.as_deref()
    }

    /// Returns the bound TCP socket address, if running over TCP.
    #[must_use]
    pub const fn tcp_addr(&self) -> Option<SocketAddr> {
        self.bound_tcp_addr
    }

    /// Signals the Admin API server accept loop to stop cleanly.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Handle for an isolated 2-thread Tokio runtime hosting [`AdminServer`].
pub struct IsolatedAdminRuntime {
    shutdown_tx: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl IsolatedAdminRuntime {
    /// Signals shutdown and joins the isolated Control Plane runtime thread.
    pub fn shutdown_and_join(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Axum Control Plane HTTP server serving `/v1/*` over UDS or TCP/TLS.
pub struct AdminServer {
    coordinator: Arc<ControlPlaneCoordinator>,
    router: Router,
}

impl AdminServer {
    /// Creates a new [`AdminServer`] wired to `coordinator`.
    #[must_use]
    pub fn new(coordinator: Arc<ControlPlaneCoordinator>) -> Self {
        let router = build_router(Arc::clone(&coordinator));
        Self {
            coordinator,
            router,
        }
    }

    /// Returns a clone of the underlying Axum [`Router`] (useful for in-process `tower::ServiceExt` tests).
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Serves a single accepted async byte stream (`UnixStream`, `TcpStream`, TLS stream, or
    /// `tokio::io::DuplexStream`) using Hyper's hardened HTTP/1.1 + HTTP/2 auto connection builder
    /// with `peer` credentials injected into Axum request extensions.
    pub async fn serve_io<S>(&self, stream: S, peer: ConnectionPeer)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        serve_connection(stream, peer, self.router.clone()).await;
    }

    /// Performs a real OpenSSL TLS 1.2+ / mTLS server handshake over `stream`, extracts the
    /// verified `ClientCertIdentity` from the peer X.509 certificate, and serves HTTP/1.1 or
    /// HTTP/2 over the encrypted channel (`NGN-SEC-001`).
    pub async fn serve_tls_io<S>(&self, stream: S, remote_addr: String, acceptor: &SslAcceptor)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let auth_cfg = self.coordinator.auth();
        serve_tls_stream(
            stream,
            remote_addr,
            acceptor,
            &auth_cfg,
            self.router.clone(),
        )
        .await;
    }

    /// Binds and serves over the Unix Domain Socket at `path` with `mode` permissions (`0660`)
    /// and optional `admin_api.group` ownership, eliminating the `bind()`-then-`chmod()` TOCTOU
    /// race via a `0o700` staging directory + atomic `rename()` (`NGN-SEC-033`).
    pub async fn spawn_unix(
        self,
        path: PathBuf,
        mode: u32,
    ) -> Result<AdminServerHandle, AdminError> {
        let configured_group = self.coordinator.admin_config().group.clone();
        let path_for_bind = path.clone();

        let (std_listener, bound_inode_id) = tokio::task::spawn_blocking(move || {
            use std::os::unix::fs::MetadataExt as _;

            let listener =
                bind_unix_socket_atomic(&path_for_bind, mode, configured_group.as_deref())?;
            let inode_id = std::fs::symlink_metadata(&path_for_bind)
                .ok()
                .map(|meta| (meta.dev(), meta.ino()));
            Ok::<_, AdminError>((listener, inode_id))
        })
        .await
        .map_err(|err| AdminError::internal(format!("socket setup worker failed: {err}")))??;

        let listener = UnixListener::from_std(std_listener).map_err(|err| {
            AdminError::internal(format!(
                "failed to register async unix listener '{}': {err}",
                path.display()
            ))
        })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let router = self.router;
        let sock_cleanup = path.clone();
        let conn_gate = Arc::new(Semaphore::new(MAX_CONCURRENT_ADMIN_CONNECTIONS));

        tokio::spawn(async move {
            info!(path = %sock_cleanup.display(), "nginora-admin listening on unix socket");
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _addr)) => {
                                let Ok(permit) = Arc::clone(&conn_gate).try_acquire_owned() else {
                                    warn!("admin UDS connection limit reached; dropping excess connection");
                                    continue;
                                };
                                let peer_info = match stream.peer_cred() {
                                    Ok(cred) => UnixPeerCredInfo {
                                        uid: cred.uid(),
                                        gid: cred.gid(),
                                        pid: cred.pid(),
                                    },
                                    Err(err) => {
                                        warn!(error = %err, "failed to read UDS peer credentials; dropping connection");
                                        continue;
                                    }
                                };
                                let peer = ConnectionPeer::Unix(peer_info);
                                let app = router.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    serve_connection(stream, peer, app).await;
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "admin unix accept error");
                            }
                        }
                    }
                }
            }
            // NGN-SEC-075 & Tier-2 handoff safety: only unlink the UDS path on shutdown if its
            // `(dev, ino)` still matches the socket bound by this process (never delete a live
            // replacement process's rebound UDS socket!).
            let _ = tokio::task::spawn_blocking(move || {
                use std::os::unix::fs::MetadataExt as _;

                if let Some(expected_id) = bound_inode_id
                    && let Ok(cur_meta) = std::fs::symlink_metadata(&sock_cleanup)
                    && (cur_meta.dev(), cur_meta.ino()) == expected_id
                {
                    let _ = std::fs::remove_file(&sock_cleanup);
                }
            })
            .await;
        });

        Ok(AdminServerHandle {
            shutdown_tx,
            bound_unix_path: Some(path),
            bound_tcp_addr: None,
        })
    }

    /// Binds and serves over a TCP listener, enforcing `NGN-E0140` (non-loopback plaintext blocked)
    /// and performing real OpenSSL TLS 1.2+ / mTLS handshakes whenever `ssl == true` (`NGN-SEC-001`).
    ///
    /// Verified `ClientCertIdentity` is derived strictly from the post-handshake TLS peer
    /// certificate (`ssl.peer_certificate()`), never from caller-supplied static parameters.
    pub async fn spawn_tcp(
        self,
        addr: SocketAddr,
        ssl: bool,
    ) -> Result<AdminServerHandle, AdminError> {
        if !ssl && !addr.ip().is_loopback() {
            return Err(AdminError::validation(
                "NGN-E0140",
                format!(
                    "binding plaintext admin_api listener on non-loopback address '{addr}' is forbidden"
                ),
                Vec::new(),
            ));
        }

        let tls_acceptor: Option<Arc<SslAcceptor>> = if ssl {
            let cfg_clone = self.coordinator.admin_config().clone();
            let acceptor =
                tokio::task::spawn_blocking(move || build_admin_ssl_acceptor(&cfg_clone))
                    .await
                    .map_err(|err| {
                        AdminError::internal(format!("admin TLS builder task failed: {err}"))
                    })??;
            Some(Arc::new(acceptor))
        } else {
            None
        };

        let listener = TcpListener::bind(addr).await.map_err(|err| {
            let suffix = if err.kind() == std::io::ErrorKind::AddrInUse {
                " (address already in use)"
            } else {
                ""
            };
            AdminError::internal(format!(
                "failed to bind admin TCP listener '{addr}'{suffix}: {err}"
            ))
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            AdminError::internal(format!("failed to read bound TCP address: {err}"))
        })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let router = self.router;
        let coord_for_auth = Arc::clone(&self.coordinator);
        let conn_gate = Arc::new(Semaphore::new(MAX_CONCURRENT_ADMIN_CONNECTIONS));
        let ip_tracker = Arc::new(IpConnTracker::new(MAX_ADMIN_CONNS_PER_IP));

        tokio::spawn(async move {
            info!(addr = %local_addr, ssl, "nginora-admin listening on TCP");
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, remote)) => {
                                let Ok(permit) = Arc::clone(&conn_gate).try_acquire_owned() else {
                                    warn!(remote = %remote, "admin TCP connection limit reached; dropping connection");
                                    continue;
                                };
                                let Some(ip_permit) = Arc::clone(&ip_tracker).try_acquire(remote.ip()) else {
                                    warn!(remote = %remote, "admin per-IP connection limit reached; dropping connection");
                                    continue;
                                };
                                let app = router.clone();
                                let maybe_acceptor = tls_acceptor.clone();
                                let auth_for_conn = coord_for_auth.auth();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ip_permit = ip_permit;
                                    match maybe_acceptor {
                                        Some(acceptor) => {
                                            serve_tls_stream(
                                                stream,
                                                remote.to_string(),
                                                &acceptor,
                                                &auth_for_conn,
                                                app,
                                            )
                                            .await;
                                        }
                                        None => {
                                            let peer = ConnectionPeer::Tcp {
                                                remote_addr: remote.to_string(),
                                                mtls_client: None,
                                            };
                                            serve_connection(stream, peer, app).await;
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "admin TCP accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(AdminServerHandle {
            shutdown_tx,
            bound_unix_path: None,
            bound_tcp_addr: Some(local_addr),
        })
    }

    /// Starts the server according to `coordinator.admin_config()`.
    pub async fn spawn_from_config(self) -> Result<AdminServerHandle, AdminError> {
        let cfg = self.coordinator.admin_config();
        let target = AdminBindTarget::from_config(&cfg.listen, cfg.mode, cfg.ssl)?;
        match target {
            AdminBindTarget::UnixSocket { path, mode } => self.spawn_unix(path, mode).await,
            AdminBindTarget::Tcp { addr, ssl } => self.spawn_tcp(addr, ssl).await,
        }
    }
}

/// Launches [`AdminServer`] on an **isolated 2-thread Tokio runtime** on a dedicated OS thread,
/// ensuring Data Plane CPU saturation can never starve operator Control Plane commands.
pub fn spawn_isolated_admin_runtime(
    coordinator: Arc<ControlPlaneCoordinator>,
) -> Result<IsolatedAdminRuntime, AdminError> {
    spawn_isolated_admin_runtime_with_upgrade(coordinator, false)
}

/// Launches [`AdminServer`] on an **isolated 2-thread Tokio runtime**, optionally retrying
/// transient `AddrInUse` TCP binds during Tier-2 upgrades (`upgrade_mode == true`) while the
/// draining predecessor releases its non-transferred admin port after Pingora's `CLOSE_TIMEOUT`.
pub fn spawn_isolated_admin_runtime_with_upgrade(
    coordinator: Arc<ControlPlaneCoordinator>,
    upgrade_mode: bool,
) -> Result<IsolatedAdminRuntime, AdminError> {
    let cfg = coordinator.admin_config();
    let target = AdminBindTarget::from_config(&cfg.listen, cfg.mode, cfg.ssl)?;
    // Eagerly validate TLS acceptor configuration before spawning the background thread (`NGN-SEC-001`).
    if matches!(target, AdminBindTarget::Tcp { ssl: true, .. }) {
        let _acceptor = build_admin_ssl_acceptor(&cfg)?;
    }

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let thread = std::thread::Builder::new()
        .name("nginora-admin-cp".to_owned())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("nginora-admin-worker")
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    error!(error = %err, "failed to construct isolated admin Tokio runtime");
                    return;
                }
            };

            rt.block_on(async move {
                const MAX_UPGRADE_BIND_ATTEMPTS: usize = 40;
                const UPGRADE_RETRY_INTERVAL: Duration = Duration::from_millis(200);

                let mut attempt = 0usize;
                loop {
                    let server = AdminServer::new(Arc::clone(&coordinator));
                    match server.spawn_from_config().await {
                        Ok(handle) => {
                            let cluster_handle = coordinator
                                .current_snapshot()
                                .config
                                .cluster
                                .as_ref()
                                .filter(|c| !c.nodes.is_empty() && c.secret.is_some())
                                .map(|_| {
                                    ClusterSyncClient::new(Arc::clone(&coordinator))
                                        .spawn(shutdown_rx.clone())
                                });
                            let _ = shutdown_rx.changed().await;
                            handle.shutdown();
                            if let Some(ch) = cluster_handle {
                                let _ = ch.await;
                            }
                            break;
                        }
                        Err(err)
                            if upgrade_mode
                                && attempt < MAX_UPGRADE_BIND_ATTEMPTS
                                && is_admin_addr_in_use_error(&err) =>
                        {
                            attempt = attempt.saturating_add(1);
                            tokio::select! {
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                () = tokio::time::sleep(UPGRADE_RETRY_INTERVAL) => {}
                            }
                        }
                        Err(err) => {
                            error!(error = %err, "nginora-admin failed to start");
                            break;
                        }
                    }
                }
            });
        })
        .map_err(|err| {
            AdminError::internal(format!("failed to spawn isolated admin thread: {err}"))
        })?;

    Ok(IsolatedAdminRuntime {
        shutdown_tx,
        thread: Some(thread),
    })
}

fn is_admin_addr_in_use_error(err: &AdminError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("address already in use") || lower.contains("addrinuse")
}

async fn serve_tls_stream<S>(
    stream: S,
    remote_addr: String,
    acceptor: &SslAcceptor,
    auth_cfg: &AuthConfig,
    router: Router,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ssl = match Ssl::new(acceptor.context()) {
        Ok(s) => s,
        Err(err) => {
            warn!(remote = %remote_addr, error = %err, "failed to allocate OpenSSL session for admin TCP");
            return;
        }
    };
    let mut tls_stream = match SslStream::new(ssl, stream) {
        Ok(s) => s,
        Err(err) => {
            warn!(remote = %remote_addr, error = %err, "failed to initialize SslStream for admin TCP");
            return;
        }
    };

    match tokio::time::timeout(
        ADMIN_HEADER_AND_TLS_TIMEOUT,
        Pin::new(&mut tls_stream).accept(),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            warn!(remote = %remote_addr, error = %err, "admin TLS/mTLS handshake rejected");
            return;
        }
        Err(_) => {
            warn!(remote = %remote_addr, "admin TLS handshake timed out");
            return;
        }
    }

    let mtls_client = extract_verified_client_identity(tls_stream.ssl(), auth_cfg);
    let peer = ConnectionPeer::Tcp {
        remote_addr,
        mtls_client,
    };
    serve_connection(tls_stream, peer, router).await;
}

fn extract_verified_client_identity(
    ssl: &openssl::ssl::SslRef,
    auth_cfg: &AuthConfig,
) -> Option<ClientCertIdentity> {
    if ssl.verify_result() != X509VerifyResult::OK {
        return None;
    }
    let cert = ssl.peer_certificate()?;
    let subject_name = cert.subject_name();
    let subject_dn = format_x509_subject_dn(subject_name);
    let ous = all_nid_strings(subject_name, Nid::ORGANIZATIONALUNITNAME);
    Some(auth_cfg.resolve_mtls_identity_with_ous(subject_dn, &ous))
}

fn format_x509_subject_dn(name: &X509NameRef) -> String {
    let cn = first_nid_string(name, Nid::COMMONNAME);
    let ous = all_nid_strings(name, Nid::ORGANIZATIONALUNITNAME);
    let org = first_nid_string(name, Nid::ORGANIZATIONNAME);

    let mut parts = Vec::with_capacity(2 + ous.len());
    if let Some(cn_val) = cn {
        parts.push(format!("CN={cn_val}"));
    }
    for ou_val in ous {
        parts.push(format!("OU={ou_val}"));
    }
    if let Some(o_val) = org {
        parts.push(format!("O={o_val}"));
    }
    if parts.is_empty() {
        "CN=verified-mtls-client".to_owned()
    } else {
        parts.join(",")
    }
}

fn first_nid_string(name: &X509NameRef, nid: Nid) -> Option<String> {
    name.entries_by_nid(nid)
        .next()
        .and_then(|entry| entry.data().to_string().ok())
        .filter(|s| !s.contains('\0'))
}

fn all_nid_strings(name: &X509NameRef, nid: Nid) -> Vec<String> {
    name.entries_by_nid(nid)
        .filter_map(|entry| entry.data().to_string().ok())
        .filter(|s| !s.contains('\0'))
        .collect()
}

/// Builds a real OpenSSL [`SslAcceptor`] for remote/TLS `admin_api` listeners (`NGN-SEC-001`, `NGN-SEC-054`).
pub fn build_admin_ssl_acceptor(cfg: &AdminApiConfig) -> Result<SslAcceptor, AdminError> {
    let cert_path_str = cfg.ssl_certificate.as_deref().ok_or_else(|| {
        AdminError::validation(
            "NGN-E0103",
            "admin_api with 'ssl on;' requires 'ssl_certificate'",
            Vec::new(),
        )
    })?;
    let key_secret = cfg.ssl_certificate_key.as_ref().ok_or_else(|| {
        AdminError::validation(
            "NGN-E0103",
            "admin_api with 'ssl on;' requires 'ssl_certificate_key'",
            Vec::new(),
        )
    })?;

    let cert_bytes =
        read_regular_non_symlink_file(Path::new(cert_path_str), false, "ssl_certificate")?;
    let key_bytes = Zeroizing::new(read_regular_non_symlink_file(
        Path::new(key_secret.expose()),
        true,
        "ssl_certificate_key",
    )?);

    let cert_chain = X509::stack_from_pem(&cert_bytes).map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("invalid admin_api ssl_certificate PEM: {err}"),
            Vec::new(),
        )
    })?;
    let mut chain_iter = cert_chain.into_iter();
    let leaf = chain_iter.next().ok_or_else(|| {
        AdminError::validation(
            "NGN-E0103",
            "admin_api ssl_certificate contains no X.509 certificates",
            Vec::new(),
        )
    })?;
    let pkey = PKey::private_key_from_pem(&key_bytes).map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("invalid admin_api ssl_certificate_key PEM: {err}"),
            Vec::new(),
        )
    })?;

    let leaf_pub = leaf.public_key().map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("failed to extract public key from admin_api ssl_certificate: {err}"),
            Vec::new(),
        )
    })?;
    if !leaf_pub.public_eq(&pkey) {
        return Err(AdminError::validation(
            "NGN-E0103",
            "admin_api ssl_certificate public key does not match ssl_certificate_key",
            Vec::new(),
        ));
    }

    let mut builder =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(|err| {
            AdminError::internal(format!("failed to initialize OpenSSL SslAcceptor: {err}"))
        })?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|err| AdminError::internal(format!("failed to set TLS 1.2 floor: {err}")))?;
    builder.set_certificate(&leaf).map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("failed to configure admin_api leaf certificate: {err}"),
            Vec::new(),
        )
    })?;
    for intermediate in chain_iter {
        builder.add_extra_chain_cert(intermediate).map_err(|err| {
            AdminError::validation(
                "NGN-E0103",
                format!("failed to attach intermediate certificate: {err}"),
                Vec::new(),
            )
        })?;
    }
    builder.set_private_key(&pkey).map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("failed to configure admin_api private key: {err}"),
            Vec::new(),
        )
    })?;
    builder.check_private_key().map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("admin_api private key verification failed: {err}"),
            Vec::new(),
        )
    })?;

    if cfg.ssl_verify_client {
        let ca_path_str = cfg.ssl_client_certificate.as_deref().ok_or_else(|| {
            AdminError::validation(
                "NGN-E0103",
                "admin_api 'ssl_verify_client on;' requires 'ssl_client_certificate'",
                Vec::new(),
            )
        })?;
        let ca_bytes =
            read_regular_non_symlink_file(Path::new(ca_path_str), false, "ssl_client_certificate")?;
        let ca_certs = X509::stack_from_pem(&ca_bytes).map_err(|err| {
            AdminError::validation(
                "NGN-E0103",
                format!("invalid admin_api ssl_client_certificate PEM: {err}"),
                Vec::new(),
            )
        })?;
        if ca_certs.is_empty() {
            return Err(AdminError::validation(
                "NGN-E0103",
                "admin_api ssl_client_certificate contains no CA certificates",
                Vec::new(),
            ));
        }
        for ca in ca_certs {
            let _ = builder.add_client_ca(&ca);
            builder.cert_store_mut().add_cert(ca).map_err(|err| {
                AdminError::validation(
                    "NGN-E0103",
                    format!("failed to add client CA to trust store: {err}"),
                    Vec::new(),
                )
            })?;
        }
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    } else if let Some(ca_path_str) = cfg.ssl_client_certificate.as_deref() {
        let ca_bytes =
            read_regular_non_symlink_file(Path::new(ca_path_str), false, "ssl_client_certificate")?;
        let ca_certs = X509::stack_from_pem(&ca_bytes).map_err(|err| {
            AdminError::validation(
                "NGN-E0103",
                format!("invalid admin_api ssl_client_certificate PEM: {err}"),
                Vec::new(),
            )
        })?;
        for ca in ca_certs {
            let _ = builder.add_client_ca(&ca);
            builder.cert_store_mut().add_cert(ca).map_err(|err| {
                AdminError::validation(
                    "NGN-E0103",
                    format!("failed to add client CA to trust store: {err}"),
                    Vec::new(),
                )
            })?;
        }
        builder.set_verify(SslVerifyMode::PEER);
    } else {
        builder.set_verify(SslVerifyMode::NONE);
    }

    Ok(builder.build())
}

fn read_regular_non_symlink_file(
    path: &Path,
    require_private_0600: bool,
    label: &str,
) -> Result<Vec<u8>, AdminError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("failed to access admin_api {label}: {err}"),
            Vec::new(),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AdminError::validation(
            "NGN-E0103",
            format!("admin_api {label} must be a regular non-symlink file"),
            Vec::new(),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("failed to open admin_api {label}: {err}"),
            Vec::new(),
        )
    })?;
    let fd_meta = file.metadata().map_err(|err| {
        AdminError::validation(
            "NGN-E0103",
            format!("failed to inspect admin_api {label}: {err}"),
            Vec::new(),
        )
    })?;
    if !fd_meta.is_file() {
        return Err(AdminError::validation(
            "NGN-E0103",
            format!("admin_api {label} is not a regular file"),
            Vec::new(),
        ));
    }
    #[cfg(unix)]
    if require_private_0600 {
        use std::os::unix::fs::PermissionsExt;
        let mode = fd_meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(AdminError::validation(
                "NGN-E0103",
                format!(
                    "admin_api {label} has insecure permissions {:04o}; group/other bits must be 0 (e.g. 0600)",
                    mode
                ),
                Vec::new(),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private_0600;

    let mut buf = Vec::with_capacity(usize::try_from(fd_meta.len().min(1024 * 1024)).unwrap_or(0));
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            AdminError::validation(
                "NGN-E0103",
                format!("failed to read admin_api {label}: {err}"),
                Vec::new(),
            )
        })?;
    if buf.len() > 1024 * 1024 {
        return Err(AdminError::validation(
            "NGN-E0103",
            format!("admin_api {label} exceeds 1 MiB PEM limit"),
            Vec::new(),
        ));
    }
    Ok(buf)
}

struct IpConnTracker {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl IpConnTracker {
    fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: Arc<Self>, ip: IpAddr) -> Option<IpConnPermit> {
        {
            let Ok(mut guard) = self.counts.lock() else {
                return None;
            };
            let entry = guard.entry(ip).or_insert(0);
            if *entry >= self.max_per_ip {
                return None;
            }
            *entry = entry.saturating_add(1);
        }
        Some(IpConnPermit { tracker: self, ip })
    }
}

struct IpConnPermit {
    tracker: Arc<IpConnTracker>,
    ip: IpAddr,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tracker.counts.lock()
            && let Some(count) = guard.get_mut(&self.ip)
        {
            if *count <= 1 {
                guard.remove(&self.ip);
            } else {
                *count = count.saturating_sub(1);
            }
        }
    }
}

struct IdleTimeoutStream<S> {
    inner: S,
    deadline: Pin<Box<tokio::time::Sleep>>,
    timeout: Duration,
}

impl<S> IdleTimeoutStream<S> {
    fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep(timeout)),
            timeout,
        }
    }
}

impl<S> AsyncRead for IdleTimeoutStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    let next = tokio::time::Instant::now() + self.timeout;
                    self.deadline.as_mut().reset(next);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => match self.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "admin connection read idle timeout",
                ))),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl<S> AsyncWrite for IdleTimeoutStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    let next = tokio::time::Instant::now() + self.timeout;
                    self.deadline.as_mut().reset(next);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => match self.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "admin connection write idle timeout",
                ))),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn serve_connection<S>(stream: S, peer: ConnectionPeer, router: Router)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let timed_stream = IdleTimeoutStream::new(stream, ADMIN_CONN_IDLE_TIMEOUT);
    let io = TokioIo::new(timed_stream);
    let svc = service_fn(move |mut req: Request<Incoming>| {
        let app = router.clone();
        let peer_clone = peer.clone();
        async move {
            req.extensions_mut().insert(peer_clone);
            let mapped = req.map(Body::new);
            app.oneshot(mapped).await
        }
    });

    // NGN-SEC-039 & NGN-AUDIT-052: Enforce 10s header read timeout, 30s idle/body timeout,
    // HTTP/2 keepalive pings, and 64-stream HTTP/2 concurrency cap.
    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(ADMIN_HEADER_AND_TLS_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .keep_alive_timeout(Duration::from_secs(10))
        .max_concurrent_streams(ADMIN_HTTP2_MAX_CONCURRENT_STREAMS);

    if let Err(err) = builder.serve_connection(io, svc).await {
        warn!(error = %err, "admin HTTP connection closed with error");
    }
}

/// Atomically binds, permissions (`mode`), optionally group-owns (`group`), and renames a Unix
/// Domain Socket inside a private `0o700` staging directory so no unprivileged local process can
/// race the `bind()` -> `chmod()` window (`NGN-SEC-033`).
fn bind_unix_socket_atomic(
    target_path: &Path,
    mode: u32,
    group_name: Option<&str>,
) -> Result<std::os::unix::net::UnixListener, AdminError> {
    if mode > 0o777 || (mode & 0o007) != 0 {
        return Err(AdminError::validation(
            "NGN-E0103",
            format!(
                "admin_api unix socket mode {mode:#o} must not exceed 0777 or grant world permissions (mode & 0o007 != 0)"
            ),
            Vec::new(),
        ));
    }
    let parent = match target_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    // Verify or create parent directory (`0o750`, never following a symlink parent).
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AdminError::internal(format!(
                    "admin unix socket parent '{}' must be a non-symlink directory",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o750);
                builder.create(parent).map_err(|e| {
                    AdminError::internal(format!(
                        "failed to create admin socket directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        Err(err) => {
            return Err(AdminError::internal(format!(
                "failed to stat admin socket directory '{}': {err}",
                parent.display()
            )));
        }
    }

    // Reject symlinks or regular directories at `target_path` using `symlink_metadata` (never `path.exists()`).
    match std::fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(AdminError::internal(format!(
                    "refusing to replace symlink or directory at admin socket '{}'",
                    target_path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(AdminError::internal(format!(
                "failed to inspect existing admin socket '{}': {err}",
                target_path.display()
            )));
        }
    }

    // Create a short private `0o700` staging directory inside `parent` (`<parent>/.s-<8hex>/s`)
    // keeping total `sun_path` well within macOS's 104-byte `AF_UNIX` limit.
    let mut rand_bytes = [0u8; 4];
    getrandom::fill(&mut rand_bytes).map_err(|err| {
        AdminError::internal(format!(
            "CSPRNG getrandom failed for UDS staging dir: {err}"
        ))
    })?;
    let mut rand_hex = String::with_capacity(8);
    for b in rand_bytes {
        let _ = write!(rand_hex, "{b:02x}");
    }

    let staging_dir = parent.join(format!(".s-{rand_hex}"));
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&staging_dir).map_err(|err| {
            AdminError::internal(format!(
                "failed to create 0700 UDS staging directory '{}': {err}",
                staging_dir.display()
            ))
        })?;
    }

    let staging_sock = staging_dir.join("s");
    let bind_result = (|| -> Result<std::os::unix::net::UnixListener, AdminError> {
        let listener = std::os::unix::net::UnixListener::bind(&staging_sock).map_err(|err| {
            AdminError::internal(format!(
                "failed to bind staged admin unix socket '{}': {err}",
                staging_sock.display()
            ))
        })?;

        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staging_sock, std::fs::Permissions::from_mode(mode))
                .map_err(|err| {
                    AdminError::internal(format!(
                        "failed to set permissions {mode:04o} on staged socket: {err}"
                    ))
                })?;
        }

        if let Some(grp_name) = group_name {
            let trimmed_grp = grp_name.trim();
            if !trimmed_grp.is_empty() {
                let grp = nix::unistd::Group::from_name(trimmed_grp)
                    .map_err(|err| {
                        AdminError::internal(format!(
                            "failed to look up admin_api group '{trimmed_grp}': {err}"
                        ))
                    })?
                    .ok_or_else(|| {
                        AdminError::validation(
                            "NGN-E0103",
                            format!("configured admin_api group '{trimmed_grp}' does not exist"),
                            Vec::new(),
                        )
                    })?;
                nix::unistd::chown(&staging_sock, None, Some(grp.gid)).map_err(|err| {
                    AdminError::internal(format!(
                        "failed to chown admin unix socket to group '{trimmed_grp}' (gid {}): {err}",
                        grp.gid
                    ))
                })?;
            }
        }

        std::fs::rename(&staging_sock, target_path).map_err(|err| {
            AdminError::internal(format!(
                "failed to atomically rename staged admin socket to '{}': {err}",
                target_path.display()
            ))
        })?;

        listener.set_nonblocking(true).map_err(|err| {
            AdminError::internal(format!(
                "failed to set nonblocking mode on admin unix socket: {err}"
            ))
        })?;

        Ok(listener)
    })();

    let _ = std::fs::remove_file(&staging_sock);
    let _ = std::fs::remove_dir(&staging_dir);
    bind_result
}
