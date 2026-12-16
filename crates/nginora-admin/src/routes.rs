//! Axum 0.8 REST/JSON router exposing all 25 OpenAPI 3.1 endpoints from
//! `docs/api/openapi-admin-v1.yaml` plus `diff`, `overlay`, `waf/mode`, `waf/ratelimits`, and `audit`,
//! hardened with per-route body limits, Viewer parse concurrency caps, DNS-rebinding `Host` guards,
//! and browser CSRF / cross-origin defenses (`NGN-SEC-038`, `NGN-SEC-039`).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, OriginalUri, Path, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HOST, ORIGIN,
    REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use tokio::sync::Semaphore;

use crate::auth::{ActorIdentity, ConnectionPeer, Role, parse_if_match_epoch, peer_rate_limit_key};
use crate::cluster::{
    CLUSTER_REPLAY_WINDOW_SECS, CLUSTER_SIGNATURE_HEADER, CLUSTER_TIMESTAMP_HEADER,
    verify_cluster_signature_with_cache,
};
use crate::coordinator::ControlPlaneCoordinator;
use crate::dashboard::{DASHBOARD_APP_JS, DASHBOARD_HTML};
use crate::error::AdminError;
use crate::models::{
    AddUpstreamServerRequest, AuditListResponse, AuditQuery, CachePurgeRequest, CertListResponse,
    CertUploadRequest, CidrQuery, ClusterStateResponse, ClusterSyncRequest, ClusterSyncResponse,
    CreateWafBanRequest, GetConfigQuery, HealthResponse, OverlayResponse,
    PatchUpstreamServerRequest, PatchWafModeRequest, ReloadConfigQuery, RollbackRequest,
    RouteExplainRequest, ServerAddrQuery, StatsResponse, UpstreamListResponse, WafBansListResponse,
};
use crate::render::render_config_as_conf;
use crate::server::AdminBindTarget;

/// Default maximum request body size (`64 KiB`) for JSON control/overlay endpoints (`NGN-SEC-039`).
pub const CONTROL_JSON_BODY_LIMIT: usize = 64 * 1024;

/// Maximum request body size (`1 MiB`) for config validate/diff/reload and PEM cert uploads (`NGN-SEC-039`).
pub const CONFIG_CERT_BODY_LIMIT: usize = 1024 * 1024;

/// Maximum concurrent `Viewer` `spawn_blocking` configuration parse jobs (`NGN-SEC-039`).
pub const MAX_CONCURRENT_VIEWER_CONFIG_PARSES: usize = 8;

#[derive(Clone)]
struct RouterState {
    coord: Arc<ControlPlaneCoordinator>,
    viewer_parse_gate: Arc<Semaphore>,
}

/// Builds the complete `/v1/*` (and `/api/v1/*` alias) Axum [`Router`] backed by `coordinator`.
pub fn build_router(coordinator: Arc<ControlPlaneCoordinator>) -> Router {
    let state = RouterState {
        coord: Arc::clone(&coordinator),
        viewer_parse_gate: Arc::new(Semaphore::new(MAX_CONCURRENT_VIEWER_CONFIG_PARSES)),
    };

    let control_routes = Router::new()
        // System (3 OpenAPI endpoints + telemetry stats + cluster state)
        .route("/v1/health", get(get_health))
        .route("/v1/status", get(get_status))
        .route("/v1/stats", get(get_stats))
        .route("/v1/metrics", get(get_metrics))
        .route("/v1/cluster/state", get(get_cluster_state))
        // Config read + rollback
        .route("/v1/config", get(get_config))
        .route("/v1/config/rollback", post(rollback_config))
        // Upstreams (7 OpenAPI endpoints)
        .route("/v1/upstreams", get(list_upstreams))
        .route("/v1/upstreams/{name}", get(get_upstream))
        .route(
            "/v1/upstreams/{name}/servers",
            post(add_upstream_server)
                .patch(patch_upstream_server_by_query)
                .delete(delete_upstream_server_by_query),
        )
        .route(
            "/v1/upstreams/{name}/servers/{addr}",
            patch(patch_upstream_server_by_path).delete(delete_upstream_server_by_path),
        )
        // WAF (6 OpenAPI endpoints + /v1/waf/mode + /v1/waf/ratelimits)
        .route("/v1/waf/status", get(get_waf_status))
        .route(
            "/v1/waf/bans",
            get(list_waf_bans)
                .post(create_waf_ban)
                .delete(delete_waf_ban_by_query),
        )
        .route(
            "/v1/waf/bans/{cidr}",
            axum::routing::delete(delete_waf_ban_by_path),
        )
        .route("/v1/waf/rules/reload", post(reload_waf_rules))
        .route("/v1/waf/mode", patch(patch_waf_mode))
        .route("/v1/waf/ratelimits", get(list_waf_rate_limits))
        // Certificates & ACME (list + renew)
        .route("/v1/certs", get(list_certs))
        .route("/v1/certs/{domain}/renew", post(renew_acme_cert))
        // Cache & Routing (2 OpenAPI endpoints)
        .route("/v1/cache/purge", post(purge_cache))
        .route("/v1/routes/explain", post(explain_route))
        // Overlay & Audit inspection
        .route("/v1/overlay", get(get_overlay))
        .route("/v1/audit", get(get_audit))
        .layer(DefaultBodyLimit::max(CONTROL_JSON_BODY_LIMIT));

    let large_payload_routes = Router::new()
        .route("/v1/config/validate", post(validate_config))
        .route("/v1/config/diff", post(diff_config))
        .route("/v1/config/reload", post(reload_config))
        .route("/v1/certs/upload", post(upload_cert))
        .route("/v1/cluster/sync", post(post_cluster_sync))
        .layer(DefaultBodyLimit::max(CONFIG_CERT_BODY_LIMIT));

    let v1 = control_routes.merge(large_payload_routes).with_state(state);

    let dashboard_routes = Router::new()
        .route("/dashboard", get(get_dashboard_html))
        .route("/dashboard/", get(get_dashboard_html))
        .route("/dashboard/app.js", get(get_dashboard_js));

    Router::new()
        .merge(dashboard_routes)
        .merge(v1.clone())
        .nest("/api", v1)
        .layer(middleware::from_fn_with_state(
            coordinator,
            security_headers_and_csrf_guard,
        ))
}

/// Enforces DNS-rebinding `Host` checks, browser `Origin` / `Sec-Fetch-Site` CSRF rejection,
/// ambient-credential TCP mutation `Content-Type` / anti-CSRF header gating, and response
/// security headers (`NGN-SEC-038`).
async fn security_headers_and_csrf_guard(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(err) = check_csrf_and_host_policy(&coord, &req) {
        let mut resp = err.into_response();
        attach_security_response_headers(resp.headers_mut());
        return resp;
    }

    let mut resp = next.run(req).await;
    attach_security_response_headers(resp.headers_mut());
    resp
}

fn attach_security_response_headers(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
}

fn check_csrf_and_host_policy(
    coord: &ControlPlaneCoordinator,
    req: &Request,
) -> Result<(), AdminError> {
    let headers = req.headers();

    // 1. Reject cross-site Fetch Metadata requests across all `Sec-Fetch-Site` headers,
    //    except clean top-level browser `GET /dashboard` (or `/dashboard/`) document navigation.
    let allow_cross_site_dashboard_nav = is_top_level_dashboard_navigation(req);
    for val in headers.get_all("sec-fetch-site") {
        let Ok(sfs) = val.to_str() else {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                "malformed Sec-Fetch-Site header rejected on Admin API",
            ));
        };
        if sfs.trim().eq_ignore_ascii_case("cross-site") && !allow_cross_site_dashboard_nav {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                "cross-site browser requests are forbidden on Admin API",
            ));
        }
    }

    // Extract single `Host` header (reject ambiguous multi-Host requests).
    let mut host_iter = headers.get_all(HOST).iter();
    let single_host = match (host_iter.next(), host_iter.next()) {
        (_, Some(_)) => {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                "multiple Host headers rejected on Admin API",
            ));
        }
        (Some(v), None) => Some(v.to_str().map_err(|_| {
            AdminError::forbidden("NGN-E0403", "non-ASCII Host header rejected on Admin API")
        })?),
        (None, None) => None,
    };

    let admin_cfg = coord.admin_config();

    // 2. Reject cross-origin browser `Origin` headers across all occurrences.
    for val in headers.get_all(ORIGIN) {
        let Ok(raw_origin) = val.to_str() else {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                "malformed Origin header rejected by Admin API CSRF protection",
            ));
        };
        if !is_same_origin_request(raw_origin, single_host, admin_cfg.ssl) {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                "browser Origin header rejected by Admin API CSRF protection",
            ));
        }
    }

    let peer = req.extensions().get::<ConnectionPeer>();

    // 3. DNS-rebinding protection on loopback TCP listeners: verify `Host` is a loopback authority.
    let is_loopback_listener = is_loopback_admin_listen(&admin_cfg.listen);
    if matches!(peer, Some(ConnectionPeer::Tcp { .. })) && is_loopback_listener {
        match single_host {
            Some(raw_host) if is_trusted_loopback_host_header(raw_host) => {}
            Some(raw_host) => {
                return Err(AdminError::forbidden(
                    "NGN-E0403",
                    format!("untrusted Host header '{raw_host}' rejected on loopback Admin API"),
                ));
            }
            None => {
                return Err(AdminError::forbidden(
                    "NGN-E0403",
                    "missing Host header rejected on loopback Admin API",
                ));
            }
        }
    } else if let Some(raw_host) = single_host
        && is_loopback_listener
        && !is_trusted_loopback_host_header(raw_host)
    {
        return Err(AdminError::forbidden(
            "NGN-E0403",
            format!("untrusted Host header '{raw_host}' rejected on loopback Admin API"),
        ));
    }

    // 4. Mutating endpoints: block browser form Content-Types unconditionally, and on TCP
    //    connections without an explicit `Authorization` header (e.g., ambient browser mTLS or
    //    unauthenticated loopback), require `Content-Type: application/json` or an explicit
    //    anti-CSRF header (`X-Nginora-Admin` / `X-Requested-With`).
    let method = req.method();
    if matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase());

        if let Some(ref ct) = content_type
            && (ct.starts_with("application/x-www-form-urlencoded")
                || ct.starts_with("multipart/form-data"))
        {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                "HTML form Content-Type rejected by Admin API CSRF protection",
            ));
        }

        let has_auth_header = headers.contains_key(AUTHORIZATION);
        let has_csrf_header =
            headers.contains_key("x-nginora-admin") || headers.contains_key("x-requested-with");
        let is_json_ct = content_type
            .as_deref()
            .is_some_and(|ct| ct.contains("application/json"));

        if matches!(peer, Some(ConnectionPeer::Tcp { .. }))
            && !has_auth_header
            && !is_json_ct
            && !has_csrf_header
        {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                "mutating TCP request without Bearer token requires 'Content-Type: application/json' or 'X-Nginora-Admin' header",
            ));
        }
    }

    Ok(())
}

fn is_top_level_dashboard_navigation(req: &Request) -> bool {
    if *req.method() != Method::GET {
        return false;
    }
    let path = req.uri().path();
    if path != "/dashboard" && path != "/dashboard/" {
        return false;
    }
    let headers = req.headers();
    if headers.get_all("sec-fetch-site").iter().count() != 1 {
        return false;
    }
    let mut mode_iter = headers.get_all("sec-fetch-mode").iter();
    let Some(mode_val) = mode_iter.next() else {
        return false;
    };
    if mode_iter.next().is_some() {
        return false;
    }
    let Ok(mode_str) = mode_val.to_str() else {
        return false;
    };
    if !mode_str.trim().eq_ignore_ascii_case("navigate") {
        return false;
    }
    let mut dest_iter = headers.get_all("sec-fetch-dest").iter();
    match (dest_iter.next(), dest_iter.next()) {
        (_, Some(_)) => false,
        (Some(dest_val), None) => dest_val
            .to_str()
            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("document")),
        (None, None) => true,
    }
}

fn is_same_origin_request(raw_origin: &str, host_header: Option<&str>, ssl: bool) -> bool {
    let Some(host) = host_header.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    let expected_scheme = if ssl { "https://" } else { "http://" };
    let Some(authority) = raw_origin.trim().strip_prefix(expected_scheme) else {
        return false;
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return false;
    }
    authority.eq_ignore_ascii_case(host)
}

fn is_loopback_admin_listen(listen: &str) -> bool {
    matches!(
        AdminBindTarget::from_config(listen, None, true),
        Ok(AdminBindTarget::Tcp { addr, .. }) if addr.ip().is_loopback()
    )
}

fn is_trusted_loopback_host_header(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.parse::<u16>().is_err() {
                return false;
            }
        }
        return ipv6 == "::1";
    }
    let host_only = match trimmed.split_once(':') {
        Some((h, port)) => {
            if port.parse::<u16>().is_err() {
                return false;
            }
            h
        }
        None => trimmed,
    };
    host_only.eq_ignore_ascii_case("localhost")
        || host_only
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn auth_check(
    coord: &ControlPlaneCoordinator,
    peer: Option<&ConnectionPeer>,
    headers: &HeaderMap,
    required: Role,
) -> Result<ActorIdentity, AdminError> {
    let rate_key = peer_rate_limit_key(peer);
    if let Some(ref key) = rate_key {
        coord.auth_limiter().check_allowed(key)?;
    }
    match coord
        .auth()
        .authenticate_and_authorize(peer, headers, required)
    {
        Ok(actor) => {
            if let Some(ref key) = rate_key {
                coord.auth_limiter().record_success(key);
            }
            Ok(actor)
        }
        Err(err @ AdminError::Unauthorized { .. }) => {
            if let Some(ref key) = rate_key {
                coord.auth_limiter().record_failure(key);
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"))
}

// ============================================================================
// System Handlers
// ============================================================================

async fn get_health(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<HealthResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let snap = state.coord.current_snapshot();
    Ok(Json(HealthResponse {
        status: "ok".to_owned(),
        epoch: snap.epoch,
        uptime_secs: state.coord.uptime_secs(),
    }))
}

async fn get_status(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::StatusResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    Ok(Json(state.coord.status().await))
}

async fn get_stats(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<StatsResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    Ok(Json(state.coord.stats().await))
}

async fn get_metrics(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Response, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let body = state.coord.metrics_text();
    Ok((
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response())
}

// ============================================================================
// Config Handlers
// ============================================================================

async fn get_config(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<GetConfigQuery>,
) -> Result<Response, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let (epoch, base, overlay, effective) = state.coord.config_views().await;

    let view = query.view.as_deref().unwrap_or("effective");
    let format = query.format.as_deref().unwrap_or("json");

    let etag_val = HeaderValue::from_str(&format!("\"{epoch}\""))
        .map_err(|_| AdminError::internal("failed to format ETag header"))?;

    match (view, format) {
        ("effective", "json") => {
            let mut resp = Json(effective.as_ref()).into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("base", "json") => {
            let mut resp = Json(base.as_ref()).into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("overlay", "json") => {
            let mut resp = Json(overlay).into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("effective", "conf") => {
            let text = render_config_as_conf(&effective);
            let mut resp = (
                StatusCode::OK,
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                )],
                text,
            )
                .into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("base", "conf") => {
            let text = render_config_as_conf(&base);
            let mut resp = (
                StatusCode::OK,
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                )],
                text,
            )
                .into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("overlay", "conf") => {
            let text = serde_json::to_string_pretty(&overlay).map_err(|err| {
                AdminError::internal(format!("failed to serialize overlay: {err}"))
            })?;
            let mut resp = (
                StatusCode::OK,
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                )],
                text,
            )
                .into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        _ => Err(AdminError::bad_request(format!(
            "invalid query parameters: format='{format}', view='{view}'"
        ))),
    }
}

async fn validate_config(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::models::ValidationResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let _permit = state
        .viewer_parse_gate
        .acquire()
        .await
        .map_err(|_| AdminError::internal("config validation semaphore closed"))?;
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| AdminError::bad_request("request body must be valid UTF-8"))?;
    let is_json = is_json_content_type(&headers);
    let result = state.coord.validate_candidate(text, is_json).await?;
    Ok(Json(result))
}

async fn diff_config(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::models::ConfigDiffResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let _permit = state
        .viewer_parse_gate
        .acquire()
        .await
        .map_err(|_| AdminError::internal("config diff semaphore closed"))?;
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| AdminError::bad_request("request body must be valid UTF-8"))?;
    let is_json = is_json_content_type(&headers);
    let result = state.coord.diff_candidate(text, is_json).await?;
    Ok(Json(result))
}

async fn reload_config(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<ReloadConfigQuery>,
    body: Bytes,
) -> Result<Json<crate::models::ReloadResponse>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Admin,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let pushed_body = if body.is_empty() {
        None
    } else {
        let text = String::from_utf8(body.to_vec())
            .map_err(|_| AdminError::bad_request("pushed config body must be valid UTF-8"))?;
        Some((text, is_json_content_type(&headers)))
    };
    let resp = state
        .coord
        .reload_config(&actor, if_match, query.reset_overlay, pushed_body)
        .await?;
    Ok(Json(resp))
}

async fn rollback_config(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::models::ReloadResponse>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Admin,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let req: RollbackRequest = if body.is_empty() {
        RollbackRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|err| AdminError::bad_request(format!("invalid rollback JSON body: {err}")))?
    };
    let resp = state
        .coord
        .rollback_config(&actor, if_match, req.target_epoch)
        .await?;
    Ok(Json(resp))
}

// ============================================================================
// Upstream Handlers
// ============================================================================

async fn list_upstreams(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<UpstreamListResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let (epoch, upstreams) = state.coord.list_upstreams().await;
    Ok(Json(UpstreamListResponse { epoch, upstreams }))
}

async fn get_upstream(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<crate::models::UpstreamDetail>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let detail = state.coord.get_upstream(&name).await?;
    Ok(Json(detail))
}

async fn add_upstream_server(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<AddUpstreamServerRequest>,
) -> Result<(StatusCode, Json<crate::models::MutationAck>), AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state
        .coord
        .add_upstream_server(&actor, &name, if_match, req)
        .await?;
    Ok((StatusCode::CREATED, Json(ack)))
}

async fn patch_upstream_server_by_query(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<ServerAddrQuery>,
    Json(req): Json<PatchUpstreamServerRequest>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state
        .coord
        .patch_upstream_server(&actor, &name, &query.addr, if_match, req)
        .await?;
    Ok(Json(ack))
}

async fn patch_upstream_server_by_path(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path((name, addr)): Path<(String, String)>,
    Json(req): Json<PatchUpstreamServerRequest>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state
        .coord
        .patch_upstream_server(&actor, &name, &addr, if_match, req)
        .await?;
    Ok(Json(ack))
}

async fn delete_upstream_server_by_query(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<ServerAddrQuery>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state
        .coord
        .delete_upstream_server(&actor, &name, &query.addr, if_match)
        .await?;
    Ok(Json(ack))
}

async fn delete_upstream_server_by_path(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path((name, addr)): Path<(String, String)>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state
        .coord
        .delete_upstream_server(&actor, &name, &addr, if_match)
        .await?;
    Ok(Json(ack))
}

// ============================================================================
// WAF & Rate Limit Handlers
// ============================================================================

async fn get_waf_status(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::WafStatusResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    Ok(Json(state.coord.waf_status().await))
}

async fn list_waf_bans(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<WafBansListResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let (epoch, bans) = state.coord.list_waf_bans().await;
    Ok(Json(WafBansListResponse { epoch, bans }))
}

async fn create_waf_ban(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<CreateWafBanRequest>,
) -> Result<(StatusCode, Json<crate::models::MutationAck>), AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state.coord.create_waf_ban(&actor, if_match, req).await?;
    Ok((StatusCode::CREATED, Json(ack)))
}

async fn delete_waf_ban_by_query(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<CidrQuery>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state
        .coord
        .delete_waf_ban(&actor, &query.cidr, if_match)
        .await?;
    Ok(Json(ack))
}

async fn delete_waf_ban_by_path(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(cidr): Path<String>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state.coord.delete_waf_ban(&actor, &cidr, if_match).await?;
    Ok(Json(ack))
}

async fn reload_waf_rules(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::ReloadResponse>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let resp = state.coord.reload_waf_rules(&actor, if_match).await?;
    Ok(Json(resp))
}

async fn patch_waf_mode(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<PatchWafModeRequest>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state.coord.patch_waf_mode(&actor, if_match, req).await?;
    Ok(Json(ack))
}

async fn list_waf_rate_limits(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::WafRateLimitsResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    Ok(Json(state.coord.list_rate_limits()))
}

// ============================================================================
// Certificates & ACME Handlers
// ============================================================================

async fn list_certs(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<CertListResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    Ok(Json(CertListResponse {
        certs: state.coord.list_certs(),
    }))
}

async fn upload_cert(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<CertUploadRequest>,
) -> Result<(StatusCode, Json<crate::models::MutationAck>), AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Admin,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = state.coord.upload_cert(&actor, if_match, req).await?;
    Ok((StatusCode::CREATED, Json(ack)))
}

async fn renew_acme_cert(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Result<(StatusCode, Json<crate::models::AcmeRenewResponse>), AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let resp = state.coord.renew_acme_cert(&actor, &domain).await?;
    Ok((StatusCode::ACCEPTED, Json(resp)))
}

// ============================================================================
// Cache, Routing, Overlay & Audit Handlers
// ============================================================================

async fn purge_cache(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<CachePurgeRequest>,
) -> Result<Json<crate::models::CachePurgeResponse>, AdminError> {
    let actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let resp = state.coord.purge_cache(&actor, req).await?;
    Ok(Json(resp))
}

async fn explain_route(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<RouteExplainRequest>,
) -> Result<Json<crate::models::RouteExplainResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    Ok(Json(state.coord.explain_route(&req)))
}

async fn get_overlay(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<OverlayResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let (epoch, _base, overlay, _effective) = state.coord.config_views().await;
    Ok(Json(OverlayResponse { epoch, overlay }))
}

async fn get_audit(
    State(state): State<RouterState>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditListResponse>, AdminError> {
    let _actor = auth_check(
        &state.coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Viewer,
    )?;
    let limit = query.limit.unwrap_or(100).min(512);
    let (entries, verification) = state.coord.audit().recent(limit).await;
    Ok(Json(AuditListResponse {
        verification,
        entries,
    }))
}

// ============================================================================
// Embedded Dashboard Handlers
// ============================================================================

async fn get_dashboard_html() -> Response {
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
                ),
            ),
            (X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
        ],
        DASHBOARD_HTML,
    )
        .into_response()
}

async fn get_dashboard_js() -> Response {
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("application/javascript; charset=utf-8"),
            ),
            (
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'",
                ),
            ),
            (X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
        ],
        DASHBOARD_APP_JS,
    )
        .into_response()
}

// ============================================================================
// Multi-Node Cluster State Synchronization Handlers
// ============================================================================

async fn post_cluster_sync(
    State(state): State<RouterState>,
    OriginalUri(uri): OriginalUri,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ClusterSyncResponse>, AdminError> {
    let rate_key = peer_rate_limit_key(peer.as_ref().map(|e| &e.0));
    if let Some(ref key) = rate_key {
        state.coord.auth_limiter().check_allowed(key)?;
    }

    let snap = state.coord.current_snapshot();
    let cluster_secret = snap.config.cluster.as_ref().and_then(|c| c.secret.as_ref());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    match verify_cluster_signature_with_cache(
        cluster_secret,
        &headers,
        "POST",
        uri.path(),
        &body,
        (now, CLUSTER_REPLAY_WINDOW_SECS),
        Some(state.coord.cluster_replay_cache()),
    ) {
        Ok(_ts) => {
            if let Some(ref key) = rate_key {
                state.coord.auth_limiter().record_success(key);
            }
        }
        Err(err @ AdminError::Unauthorized { .. }) => {
            if let Some(ref key) = rate_key {
                state.coord.auth_limiter().record_failure(key);
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    }

    let payload: ClusterSyncRequest = serde_json::from_slice(&body)
        .map_err(|err| AdminError::bad_request(format!("invalid cluster sync JSON body: {err}")))?;
    let resp = state.coord.apply_cluster_sync(payload).await?;
    Ok(Json(resp))
}

async fn get_cluster_state(
    State(state): State<RouterState>,
    OriginalUri(uri): OriginalUri,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<ClusterStateResponse>, AdminError> {
    if headers.contains_key(CLUSTER_SIGNATURE_HEADER)
        || headers.contains_key(CLUSTER_TIMESTAMP_HEADER)
    {
        let rate_key = peer_rate_limit_key(peer.as_ref().map(|e| &e.0));
        if let Some(ref key) = rate_key {
            state.coord.auth_limiter().check_allowed(key)?;
        }

        let snap = state.coord.current_snapshot();
        let cluster_secret = snap.config.cluster.as_ref().and_then(|c| c.secret.as_ref());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match verify_cluster_signature_with_cache(
            cluster_secret,
            &headers,
            "GET",
            uri.path(),
            b"",
            (now, CLUSTER_REPLAY_WINDOW_SECS),
            Some(state.coord.cluster_replay_cache()),
        ) {
            Ok(_ts) => {
                if let Some(ref key) = rate_key {
                    state.coord.auth_limiter().record_success(key);
                }
            }
            Err(err @ AdminError::Unauthorized { .. }) => {
                if let Some(ref key) = rate_key {
                    state.coord.auth_limiter().record_failure(key);
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    } else {
        let _actor = auth_check(
            &state.coord,
            peer.as_ref().map(|e| &e.0),
            &headers,
            Role::Viewer,
        )?;
    }

    Ok(Json(state.coord.export_cluster_state().await))
}
