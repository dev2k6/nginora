//! Cross-cutting semantic validation (`NGN-E0110`..`NGN-E0145`) and Nginx compatibility &
//! security linting (`NGN-W0205`..`NGN-W0215`).

use std::collections::{BTreeMap, BTreeSet};

use nginora_ast::SourceSpan;

use crate::include::MAX_MERGED_BLOCK_DEPTH;
use crate::lower::{LocationCheckMeta, ValidationMeta};
use crate::units::{
    contains_unescaped_var, extract_listen_port, extract_var_references, is_loopback_listen_addr,
    normalize_listen_addr, parse_cidr_or_ip, parse_proxy_pass_target, validate_grpc_pass_target,
    validate_outbound_https_url, validate_so_keepalive, validate_upstream_peer_addr,
};
use crate::{
    AccessRule, AcmeChallenge, AddTrailerDirective, AuthApiKeyConfig, AuthBasicConfig,
    AuthHmacConfig, AuthJwtConfig, ClusterConfig, CompressionExtConfig, DavConfig, Diagnostic,
    DiagnosticCode, IfBlockConfig, IfCondition, LocationConfig, LocationModifier, NginoraConfig,
    ProxyCookieFlagRule, ProxyCookieRewriteRule, ProxyRedirectRule, RewriteRule, StreamConfig,
    UpstreamConfig, ValidReferersConfig, WafConfig, WafLocationConfig, WasmFilterConfig,
    WorkerProcesses,
};

/// Maximum compiled NFA bytecode size per regular expression (`1 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_SIZE_LIMIT: usize = 1024 * 1024;
/// Maximum compiled lazy DFA cache size per regular expression (`1 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_DFA_SIZE_LIMIT: usize = 1024 * 1024;
/// Maximum aggregate compiled NFA size for a `RegexSet` (`4 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_SET_SIZE_LIMIT: usize = 4 * 1024 * 1024;
/// Maximum aggregate lazy DFA cache size for a `RegexSet` (`2 MiB`, `NGN-AUDIT-064`).
pub(crate) const MAX_REGEX_SET_DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;

/// Runs all cross-cutting semantic validations and lint checks over a lowered [`NginoraConfig`].
pub(crate) fn validate_and_lint(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    check_duplicate_default_servers(meta, diagnostics);
    check_proxy_pass_rules(meta, diagnostics);
    check_variable_cycles(config, meta, diagnostics);
    check_admin_api_security(config, meta, diagnostics);
    check_acme_requirements(config, meta, diagnostics);
    check_rate_limit_backend(config, meta, diagnostics);
    check_zone_references(config, meta, diagnostics);
    check_weak_tls_protocols(meta, diagnostics);
    check_shadowed_regex_locations(meta, diagnostics);
    check_proxy_redirect_and_cookie_regexes(config, diagnostics);
    check_aggregate_regex_sets(config, diagnostics);
}

/// `NGN-E0110`: Duplicate `default_server` on two or more `server` blocks for the same `(ip, port)`.
fn check_duplicate_default_servers(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    let mut seen: BTreeMap<&str, SourceSpan> = BTreeMap::new();
    for (addr, span) in &meta.default_server_spans {
        if seen.contains_key(addr.as_str()) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0110,
                format!("duplicate 'default_server' specified for listener '{addr}'"),
                Some(*span),
                Some(
                    "only one 'server' block may declare 'default_server' for a given IP:port"
                        .to_owned(),
                ),
            ));
        } else {
            seen.insert(addr.as_str(), *span);
        }
    }
}

/// `NGN-E0120`, `NGN-E0121`, `NGN-E0103`, and `NGN-W0205` on `proxy_pass` targets.
fn check_proxy_pass_rules(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    for loc in &meta.location_checks {
        let Some((target, span)) = &loc.proxy_pass else {
            continue;
        };

        let parsed = match parse_proxy_pass_target(target) {
            Ok(p) => p,
            Err(msg) => {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(*span),
                    Some("use 'proxy_pass http://upstream_or_host[:port][/uri];'".to_owned()),
                ));
                continue;
            }
        };

        // Case 10: Regex location MUST NOT specify a static URI in `proxy_pass`
        if matches!(
            loc.modifier,
            LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
        ) && parsed.uri.is_some()
            && !parsed.has_variables
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0120,
                format!(
                    "'proxy_pass' cannot have a static URI component ('{}') inside regex location '{}'",
                    parsed.uri.unwrap_or_default(),
                    loc.pattern
                ),
                Some(*span),
                Some(
                    "omit the URI path ('proxy_pass http://upstream;') or use a variable expression ('proxy_pass http://upstream/$1;')"
                        .to_owned(),
                ),
            ));
            continue;
        }

        // Case 11: Named `@location` MUST NOT specify a static URI in `proxy_pass`
        if loc.modifier == LocationModifier::Named && parsed.uri.is_some() && !parsed.has_variables
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0121,
                format!(
                    "'proxy_pass' cannot have a URI component ('{}') inside named location '{}'",
                    parsed.uri.unwrap_or_default(),
                    loc.pattern
                ),
                Some(*span),
                Some(
                    "remove the URI suffix so the original URI is forwarded ('proxy_pass http://upstream;')"
                        .to_owned(),
                ),
            ));
            continue;
        }

        // Lint `NGN-W0205`: Trailing-slash mismatch on static prefix substitution
        if matches!(
            loc.modifier,
            LocationModifier::Prefix | LocationModifier::PreferentialPrefix
        ) && !parsed.has_variables
            && let Some(uri) = parsed.uri
        {
            let loc_trailing = loc.pattern.ends_with('/');
            let uri_trailing = uri.ends_with('/');
            if loc.pattern != "/" && loc_trailing && !uri_trailing {
                diagnostics.push(Diagnostic::warning(
                        DiagnosticCode::W0205,
                        format!(
                            "trailing-slash mismatch between 'location {}' and 'proxy_pass {target}' will concatenate paths without '/'",
                            loc.pattern
                        ),
                        Some(*span),
                        Some(format!(
                            "add a trailing slash to proxy_pass ('{target}/') or remove it from location"
                        )),
                    ));
            } else if !loc_trailing && uri_trailing && uri != "/" {
                diagnostics.push(Diagnostic::warning(
                        DiagnosticCode::W0205,
                        format!(
                            "trailing-slash mismatch between 'location {}' and 'proxy_pass {target}' may produce double slashes '//'",
                            loc.pattern
                        ),
                        Some(*span),
                        Some(format!(
                            "add a trailing slash to 'location {}/' to match 'proxy_pass {target}'",
                            loc.pattern
                        )),
                    ));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Visited,
}

/// `NGN-E0135` & `NGN-SEC-057`: Compile-time duplicate target check and cycle detection across
/// `map`, `geo`, and `split_clients` variables.
fn check_variable_cycles(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut declared_targets: BTreeMap<&str, (&'static str, Option<SourceSpan>)> = BTreeMap::new();
    let mut graph: BTreeMap<String, (Vec<String>, Option<SourceSpan>)> = BTreeMap::new();

    for (idx, m) in config.http.maps.iter().enumerate() {
        let sp = meta.map_spans.get(idx).copied();
        if let Some((prev_kind, _)) = declared_targets.get(m.target.as_str()) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "duplicate target variable '${}' declared in 'map' (already declared by '{prev_kind}')",
                    m.target
                ),
                sp,
                Some("each map, geo, and split_clients block must write to a unique target variable".to_owned()),
            ));
        } else {
            declared_targets.insert(m.target.as_str(), ("map", sp));
        }

        let mut deps = extract_var_references(&m.source);
        if let Some(def_val) = &m.default_value {
            deps.extend(extract_var_references(def_val));
        }
        for (_, val) in &m.entries {
            deps.extend(extract_var_references(val));
        }
        let entry = graph
            .entry(m.target.clone())
            .or_insert_with(|| (Vec::new(), sp));
        entry.0.extend(deps);
    }

    for (idx, g) in config.http.geos.iter().enumerate() {
        let sp = meta.geo_spans.get(idx).copied();
        if let Some((prev_kind, _)) = declared_targets.get(g.target.as_str()) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "duplicate target variable '${}' declared in 'geo' (already declared by '{prev_kind}')",
                    g.target
                ),
                sp,
                Some("each map, geo, and split_clients block must write to a unique target variable".to_owned()),
            ));
        } else {
            declared_targets.insert(g.target.as_str(), ("geo", sp));
        }

        let mut deps = Vec::new();
        if let Some(src) = &g.source {
            deps.extend(extract_var_references(src));
        }
        let entry = graph
            .entry(g.target.clone())
            .or_insert_with(|| (Vec::new(), sp));
        entry.0.extend(deps);
    }

    for (idx, sc) in config.http.split_clients.iter().enumerate() {
        let sp = meta.split_clients_spans.get(idx).copied();
        if let Some((prev_kind, _)) = declared_targets.get(sc.target.as_str()) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "duplicate target variable '${}' declared in 'split_clients' (already declared by '{prev_kind}')",
                    sc.target
                ),
                sp,
                Some("each map, geo, and split_clients block must write to a unique target variable".to_owned()),
            ));
        } else {
            declared_targets.insert(sc.target.as_str(), ("split_clients", sp));
        }

        let deps = extract_var_references(&sc.key);
        let entry = graph
            .entry(sc.target.clone())
            .or_insert_with(|| (Vec::new(), sp));
        entry.0.extend(deps);
    }

    let mut states: BTreeMap<String, VisitState> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut reported_cycles: BTreeSet<String> = BTreeSet::new();

    let vars: Vec<String> = graph.keys().cloned().collect();
    for var in &vars {
        if !states.contains_key(var) {
            dfs_cycle(
                var,
                &graph,
                &mut states,
                &mut stack,
                &mut reported_cycles,
                diagnostics,
            );
        }
    }

    // Stream `{ map ... }` maintains a separate L4 variable namespace from `http {}`.
    if let Some(stream) = &config.stream
        && !stream.maps.is_empty()
    {
        let mut stream_declared: BTreeMap<&str, SourceSpan> = BTreeMap::new();
        let mut stream_graph: BTreeMap<String, (Vec<String>, Option<SourceSpan>)> = BTreeMap::new();

        for (idx, m) in stream.maps.iter().enumerate() {
            let sp = meta.stream_map_spans.get(idx).copied();
            if stream_declared.contains_key(m.target.as_str()) {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "duplicate target variable '${}' declared in stream 'map'",
                        m.target
                    ),
                    sp,
                    Some("each stream map block must write to a unique target variable".to_owned()),
                ));
            } else if let Some(s) = sp {
                stream_declared.insert(m.target.as_str(), s);
            } else {
                stream_declared.insert(m.target.as_str(), SourceSpan::default());
            }

            let mut deps = extract_var_references(&m.source);
            if let Some(def_val) = &m.default_value {
                deps.extend(extract_var_references(def_val));
            }
            for (_, val) in &m.entries {
                deps.extend(extract_var_references(val));
            }
            let entry = stream_graph
                .entry(m.target.clone())
                .or_insert_with(|| (Vec::new(), sp));
            entry.0.extend(deps);
        }

        let mut stream_states: BTreeMap<String, VisitState> = BTreeMap::new();
        let mut stream_stack: Vec<String> = Vec::new();
        let mut stream_reported: BTreeSet<String> = BTreeSet::new();
        let stream_vars: Vec<String> = stream_graph.keys().cloned().collect();
        for var in &stream_vars {
            if !stream_states.contains_key(var) {
                dfs_cycle(
                    var,
                    &stream_graph,
                    &mut stream_states,
                    &mut stream_stack,
                    &mut stream_reported,
                    diagnostics,
                );
            }
        }
    }
}

fn dfs_cycle(
    node: &str,
    graph: &BTreeMap<String, (Vec<String>, Option<SourceSpan>)>,
    states: &mut BTreeMap<String, VisitState>,
    stack: &mut Vec<String>,
    reported: &mut BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    states.insert(node.to_owned(), VisitState::Visiting);
    stack.push(node.to_owned());

    if let Some((deps, span)) = graph.get(node) {
        for dep in deps {
            if !graph.contains_key(dep) {
                continue;
            }
            match states.get(dep) {
                Some(VisitState::Visiting) => {
                    let start_pos = stack.iter().position(|v| v == dep).unwrap_or(0);
                    let mut chain: Vec<String> = stack
                        .iter()
                        .skip(start_pos)
                        .map(|v| format!("${v}"))
                        .collect();
                    chain.push(format!("${dep}"));
                    let cycle_desc = chain.join(" -> ");
                    if reported.insert(cycle_desc.clone()) {
                        let cycle_span = graph.get(dep).and_then(|(_, sp)| *sp).or(*span);
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0135,
                            format!(
                                "circular map/geo/split_clients variable dependency detected: {cycle_desc}"
                            ),
                            cycle_span,
                            Some("remove the recursive variable reference between lookup blocks".to_owned()),
                        ));
                    }
                }
                Some(VisitState::Visited) => {}
                None => {
                    dfs_cycle(dep, graph, states, stack, reported, diagnostics);
                }
            }
        }
    }

    let _ = stack.pop();
    states.insert(node.to_owned(), VisitState::Visited);
}

/// `NGN-E0140`: Reject plaintext non-loopback TCP `admin_api` listeners or unauthenticated remote TCP.
fn check_admin_api_security(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(admin) = &config.admin_api else {
        return;
    };
    if let Some(m) = admin.mode
        && (m > 0o777 || (m & 0o007) != 0)
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "insecure or invalid admin_api UDS mode '0{m:o}': world permissions and special mode bits are forbidden (e.g. 0660 or 0600)"
            ),
            meta.admin_api_span,
            None,
        ));
    }
    if admin.listen.starts_with("unix:") {
        return;
    }

    if admin.ssl && (admin.ssl_certificate.is_none() || admin.ssl_certificate_key.is_none()) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "admin_api with 'ssl' enabled requires both 'ssl_certificate' and 'ssl_certificate_key'",
            meta.admin_api_span,
            None,
        ));
    }
    if admin.ssl && admin.ssl_verify_client && admin.ssl_client_certificate.is_none() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "admin_api with 'ssl_verify_client on;' requires 'ssl_client_certificate'",
            meta.admin_api_span,
            None,
        ));
    }

    if !is_loopback_listen_addr(&admin.listen) {
        if !admin.ssl {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0140,
                format!(
                    "plaintext non-loopback admin_api listener '{}' is forbidden",
                    admin.listen
                ),
                meta.admin_api_span,
                Some(
                    "bind admin_api to a Unix Domain Socket ('unix:/run/nginora/admin.sock'), loopback ('127.0.0.1'), or enable TLS ('ssl') with mTLS or bearer_token"
                        .to_owned(),
                ),
            ));
        } else if !admin.ssl_verify_client && admin.bearer_tokens.is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0140,
                format!(
                    "non-loopback TLS admin_api listener '{}' requires mTLS ('ssl_verify_client on;') or at least one 'bearer_token'",
                    admin.listen
                ),
                meta.admin_api_span,
                Some("configure 'ssl_verify_client on;' + 'ssl_client_certificate' or add 'bearer_token'".to_owned()),
            ));
        }
    }
}

/// `NGN-E0145`: ACME `challenge http-01` requires at least one plaintext port-80 listener.
fn check_acme_requirements(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if config.acme.is_none() {
        for sp in &meta.server_acme_spans {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "'acme on;' enabled in server block without a top-level 'acme {}' configuration block",
                Some(*sp),
                Some("define an 'acme { email ...; challenge ...; }' block in main context".to_owned()),
            ));
        }
        return;
    }

    let Some(acme) = &config.acme else {
        return;
    };

    if acme.eab_kid.is_some() != acme.eab_hmac_key.is_some() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "ACME External Account Binding requires both 'eab_kid' and 'eab_hmac_key'",
            meta.acme_span,
            None,
        ));
    }
    if let Some(url) = &acme.dns_webhook_url
        && !url.starts_with("http://")
        && !url.starts_with("https://")
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid ACME dns_webhook_url '{url}': expected 'http://' or 'https://'"),
            meta.acme_span,
            None,
        ));
    }
    if matches!(&acme.challenge, AcmeChallenge::Dns01 { provider } if provider == "webhook")
        && acme.dns_webhook_url.is_none()
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "ACME 'dns_provider webhook' requires 'dns_webhook_url' to be set",
            meta.acme_span,
            None,
        ));
    }

    if acme.challenge == AcmeChallenge::Http01
        && (!config.http.servers.is_empty() || !meta.server_acme_spans.is_empty())
    {
        let has_plaintext_http01_listener = config.http.servers.iter().any(|srv| {
            srv.listens.iter().any(|l| {
                !l.ssl
                    && (extract_listen_port(&l.addr) == Some(80)
                        || is_loopback_listen_addr(&l.addr))
            })
        });

        if !has_plaintext_http01_listener {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0145,
                "ACME 'challenge http-01' is configured without any plaintext port-80 (or loopback) 'listen' directive",
                meta.acme_span,
                Some(
                    "add a 'server { listen 80; ... }' block or switch ACME challenge to 'tls-alpn-01' or 'dns-01'"
                        .to_owned(),
                ),
            ));
        }
    }
}

/// `NGN-SEC-029`: Fail closed (`NGN-E0150`) when `rate_limit_backend` specifies
/// `on_error=fail_closed` while distributed Redis enforcement is disabled, or emit warning
/// `NGN-W0220` when `on_error=fail_open` falls back to local per-node GCRA.
fn check_rate_limit_backend(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(rlb) = &config.http.rate_limit_backend else {
        return;
    };
    let raw_url = rlb.url.expose();
    if raw_url == "[REDACTED]" {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "rate_limit_backend.url cannot be the '[REDACTED]' placeholder",
            meta.rate_limit_backend_span,
            None,
        ));
        return;
    }
    if !raw_url.starts_with("redis://")
        && !raw_url.starts_with("rediss://")
        && !raw_url.starts_with("unix:")
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "invalid rate_limit_backend URL scheme: expected 'redis://', 'rediss://', or 'unix:'",
            meta.rate_limit_backend_span,
            None,
        ));
        return;
    }

    if !rlb.fail_open {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0150,
            "rate_limit_backend with 'on_error=fail_closed' cannot be enforced because distributed Redis client execution is not enabled in the v1.0 data plane",
            meta.rate_limit_backend_span,
            Some(
                "remove 'rate_limit_backend' to use exact local sharded GCRA, or set 'on_error=fail_open' to acknowledge local per-node fallback"
                    .to_owned(),
            ),
        ));
    } else {
        diagnostics.push(Diagnostic::warning(
            DiagnosticCode::W0220,
            "rate_limit_backend with 'on_error=fail_open' falls back to local per-node GCRA rate limiting while distributed Redis execution is disabled",
            meta.rate_limit_backend_span,
            Some(
                "each Nginora instance enforces the configured limit_req_zone rate independently"
                    .to_owned(),
            ),
        ));
    }
}

/// Verifies every `limit_req`, `limit_conn`, and `proxy_cache` references a declared zone.
fn check_zone_references(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (zone, span) in &meta.limit_req_refs {
        if !config.http.limit_req_zones.contains_key(zone) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("limit_req references undeclared limit_req_zone '{zone}'"),
                Some(*span),
                Some(format!(
                    "declare 'limit_req_zone $binary_remote_addr zone={zone}:10m rate=10r/s;' in http"
                )),
            ));
        }
    }

    for (zone, span) in &meta.limit_conn_refs {
        if !config.http.limit_conn_zones.contains_key(zone) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("limit_conn references undeclared limit_conn_zone '{zone}'"),
                Some(*span),
                Some(format!(
                    "declare 'limit_conn_zone $binary_remote_addr zone={zone}:10m;' in http"
                )),
            ));
        }
    }

    for (zone, span) in &meta.proxy_cache_refs {
        if !config.http.cache_zones.contains_key(zone) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("proxy_cache references undeclared cache_zone '{zone}'"),
                Some(*span),
                Some(format!(
                    "declare 'cache_zone {zone} {{ memory_size 64m; }}' or 'proxy_cache_path ... keys_zone={zone}:10m;' in http"
                )),
            ));
        }
    }

    for (zone, span) in &meta.fastcgi_cache_refs {
        if !config.http.cache_zones.contains_key(zone) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("fastcgi_cache references undeclared cache_zone '{zone}'"),
                Some(*span),
                Some(format!(
                    "declare 'cache_zone {zone} {{ memory_size 64m; }}' or 'proxy_cache_path ... keys_zone={zone}:10m;' in http"
                )),
            ));
        }
    }
}

/// `NGN-W0210`: Warn when `ssl_protocols` includes deprecated TLS < 1.2.
fn check_weak_tls_protocols(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    for (proto, span) in &meta.ssl_protocol_tokens {
        if matches!(proto.as_str(), "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1") {
            diagnostics.push(Diagnostic::warning(
                DiagnosticCode::W0210,
                format!("ssl_protocols includes deprecated protocol '{proto}' (TLS < 1.2)"),
                Some(*span),
                Some("restrict ssl_protocols to 'TLSv1.2 TLSv1.3'".to_owned()),
            ));
        }
    }
}

/// `NGN-W0215`: Detect duplicate unreachable regex locations or regex locations shadowed by `^~`.
fn check_shadowed_regex_locations(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    for group in &meta.sibling_location_groups {
        let pref_prefixes: Vec<&str> = group
            .iter()
            .filter(|(m, _, _)| *m == LocationModifier::PreferentialPrefix)
            .map(|(_, pat, _)| pat.as_str())
            .collect();

        let mut seen_regexes: BTreeSet<(bool, &str)> = BTreeSet::new();

        for (modifier, pattern, span) in group {
            let is_regex = matches!(
                modifier,
                LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
            );
            if !is_regex {
                continue;
            }
            let ci = *modifier == LocationModifier::RegexCaseInsensitive;
            if !seen_regexes.insert((ci, pattern.as_str())) {
                diagnostics.push(Diagnostic::warning(
                    DiagnosticCode::W0215,
                    format!(
                        "unreachable duplicate regex location '{pattern}': an identical earlier regex location always matches first"
                    ),
                    Some(*span),
                    Some("remove or reorder the duplicate regex location".to_owned()),
                ));
                continue;
            }

            // Check if anchored literal prefix `^/foo/...` is completely shadowed by `location ^~ /foo/`
            if !ci
                && let Some(anchored_lit) = extract_anchored_literal_prefix(pattern)
                && let Some(shadowing) = pref_prefixes
                    .iter()
                    .find(|&&pref| anchored_lit.starts_with(pref))
            {
                diagnostics.push(Diagnostic::warning(
                            DiagnosticCode::W0215,
                            format!(
                                "regex location '{pattern}' is shadowed by preferential prefix 'location ^~ {shadowing}'"
                            ),
                            Some(*span),
                            Some(
                                "'^~' stops location matching before regex evaluation; use a regular prefix or move the route under '^~'"
                                    .to_owned(),
                            ),
                        ));
            }
        }
    }
}

/// Extracts a guaranteed literal URI prefix from an anchored regex like `^/static/.*` -> `Some("/static/")`.
#[must_use]
fn extract_anchored_literal_prefix(regex_pat: &str) -> Option<String> {
    let rest = regex_pat.strip_prefix('^')?;
    if !rest.starts_with('/') {
        return None;
    }
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let escaped = chars.next()?;
            if matches!(escaped, '.' | '/' | '-' | '_') {
                out.push(escaped);
                continue;
            }
            break;
        }
        if matches!(
            ch,
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '$'
        ) {
            // Note: if the IMMEDIATELY preceding char is quantified by `?` or `*`, pop it!
            if matches!(ch, '?' | '*') {
                let _ = out.pop();
            }
            break;
        }
        out.push(ch);
    }
    if out.len() > 1 { Some(out) } else { None }
}

/// Validates a deserialized or programmatically constructed [`NginoraConfig`] IR end-to-end
/// (`NGN-SEC-017`), enforcing all structural, regex, CIDR, port, zone-reference, variable-cycle,
/// and security invariants without requiring `.conf` lowering.
pub(crate) fn validate_ir_full(config: &NginoraConfig) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut meta = ValidationMeta::default();
    let dummy_span = SourceSpan::default();

    if config.main.worker_processes == WorkerProcesses::Count(0) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "worker_processes cannot be 0",
            None,
            None,
        ));
    }
    if config.main.pid.trim().is_empty() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "main.pid path cannot be empty",
            None,
            None,
        ));
    }
    if config.main.upgrade_sock.trim().is_empty() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "main.upgrade_sock path cannot be empty",
            None,
            None,
        ));
    }
    if config.events.worker_connections == 0 {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "events.worker_connections must be >= 1",
            None,
            None,
        ));
    }

    if let Some(admin) = &config.admin_api {
        if let Err(msg) = normalize_listen_addr(&admin.listen) {
            diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
        }
        if admin.rollback_history_size == 0 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "admin_api.rollback_history_size must be >= 1",
                None,
                None,
            ));
        }
        for tok in &admin.bearer_tokens {
            let exposed = tok.expose();
            if exposed == "[REDACTED]"
                || exposed.trim().is_empty()
                || exposed.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    "admin_api.bearer_tokens cannot contain empty, '[REDACTED]', or whitespace/control tokens",
                    None,
                    None,
                ));
            }
        }
    }

    if let Some(acme) = &config.acme {
        if let Err(msg) = validate_outbound_https_url(&acme.directory, "ACME directory URL", false)
        {
            diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
        }
        if let Some(tok) = &acme.dns_token
            && (tok.expose().trim().is_empty() || tok.expose() == "[REDACTED]")
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "acme.dns_token cannot be empty or '[REDACTED]'",
                None,
                None,
            ));
        }
        if let Some(key) = &acme.eab_hmac_key
            && (key.expose().trim().is_empty() || key.expose() == "[REDACTED]")
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "acme.eab_hmac_key cannot be empty or '[REDACTED]'",
                None,
                None,
            ));
        }
        if acme.storage.trim().is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "acme.storage path cannot be empty",
                None,
                None,
            ));
        }
        if !matches!(
            acme.key_type.as_str(),
            "ecdsa-p256" | "ecdsa-p384" | "rsa-2048" | "rsa-4096"
        ) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid ACME key_type '{}'", acme.key_type),
                None,
                None,
            ));
        }
    }

    if let Some(metrics) = &config.metrics {
        if let Err(msg) = normalize_listen_addr(&metrics.listen) {
            diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
        }
        if !metrics.path.starts_with('/') {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("metrics.path '{}' must start with '/'", metrics.path),
                None,
                None,
            ));
        }
    }

    if let Some(tracing) = &config.tracing {
        if !tracing.otlp_endpoint.starts_with("http://")
            && !tracing.otlp_endpoint.starts_with("https://")
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid tracing.otlp_endpoint '{}'", tracing.otlp_endpoint),
                None,
                None,
            ));
        }
        if !tracing.sample_ratio.is_finite() || !(0.0..=1.0).contains(&tracing.sample_ratio) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "tracing.sample_ratio must be a finite float in [0.0, 1.0]",
                None,
                None,
            ));
        }
    }

    let http = &config.http;
    if http.large_client_header_buffers.count == 0
        || http.large_client_header_buffers.size.as_u64() < 1024
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "http.large_client_header_buffers requires count >= 1 and size >= 1024",
            None,
            None,
        ));
    }
    if http.http2_max_concurrent_streams == 0 {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "http.http2_max_concurrent_streams must be >= 1",
            None,
            None,
        ));
    }
    if !(300..=599).contains(&http.limit_req_status) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid http.limit_req_status '{}': expected 300..=599",
                http.limit_req_status
            ),
            None,
            None,
        ));
    }
    if !(300..=599).contains(&http.limit_conn_status) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid http.limit_conn_status '{}': expected 300..=599",
                http.limit_conn_status
            ),
            None,
            None,
        ));
    }
    if !(1..=9).contains(&http.compression.gzip_comp_level) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid gzip_comp_level '{}': expected 1..=9",
                http.compression.gzip_comp_level
            ),
            None,
            None,
        ));
    }

    for cidr in &http.set_real_ip_from {
        if cidr != "unix:" && parse_cidr_or_ip(cidr).is_err() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid CIDR or IP '{cidr}' in http.set_real_ip_from"),
                None,
                None,
            ));
        }
    }
    validate_access_rules_ir(&http.access_rules, &mut diagnostics);
    if let Some(waf) = &http.waf {
        validate_waf_ir(waf, &mut diagnostics);
    }
    validate_compression_ext_ir(&http.compression_ext, &mut diagnostics);
    if http.proxy_cache_min_uses == 0 {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "http.proxy_cache_min_uses must be >= 1",
            None,
            None,
        ));
    }
    validate_waf_location_ir(&http.waf_location, &mut diagnostics);
    validate_auth_and_wasm_ir(
        http.auth_basic.as_ref(),
        http.auth_jwt.as_ref(),
        http.auth_apikey.as_ref(),
        http.auth_hmac.as_ref(),
        &http.wasm_filters,
        &mut diagnostics,
    );

    validate_maps_ir(&http.maps, &mut diagnostics);
    for g in &http.geos {
        validate_var_ident_ir(&g.target, "geo", &mut diagnostics);
        for (cidr, _) in &g.entries {
            if parse_cidr_or_ip(cidr).is_err() {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid CIDR or IP '{cidr}' in geo '{}'", g.target),
                    None,
                    None,
                ));
            }
        }
    }
    for sc in &http.split_clients {
        validate_var_ident_ir(&sc.target, "split_clients", &mut diagnostics);
        let mut total_pct = 0.0_f64;
        for &(pct_opt, _) in &sc.buckets {
            if let Some(pct) = pct_opt {
                if !pct.is_finite() || pct <= 0.0 || pct > 100.0 {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "invalid split_clients bucket percentage '{pct}' in '{}'",
                            sc.target
                        ),
                        None,
                        None,
                    ));
                } else {
                    total_pct += pct;
                }
            }
        }
        if total_pct > 100.000_001 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "split_clients '{}' percentages sum to {total_pct:.2}%, exceeding 100%",
                    sc.target
                ),
                None,
                None,
            ));
        }
    }

    for (zname, z) in &http.limit_req_zones {
        if zname.trim().is_empty()
            || z.memory_size.as_u64() == 0
            || z.rate.requests == 0
            || z.rate.period.millis == 0
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid limit_req_zone '{zname}' configuration"),
                None,
                None,
            ));
        }
    }
    for (zname, z) in &http.limit_conn_zones {
        if zname.trim().is_empty() || z.memory_size.as_u64() == 0 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid limit_conn_zone '{zname}' configuration"),
                None,
                None,
            ));
        }
    }

    validate_upstream_map(&http.upstreams, &mut diagnostics);
    validate_compat_features_ir(
        http.valid_referers.as_ref(),
        &http.dav,
        &http.add_trailers,
        &mut diagnostics,
    );

    if let Some(stream) = &config.stream {
        validate_stream_ir(stream, &mut diagnostics);
    }
    if let Some(cluster) = &config.cluster {
        validate_cluster_ir(cluster, &mut diagnostics);
    }

    for srv in &http.servers {
        if srv.acme_enabled {
            meta.server_acme_spans.push(dummy_span);
        }
        if let Some(bufs) = srv.large_client_header_buffers
            && (bufs.count == 0 || bufs.size.as_u64() < 1024)
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "server.large_client_header_buffers requires count >= 1 and size >= 1024",
                None,
                None,
            ));
        }
        if srv.http2_max_concurrent_streams == Some(0) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "server.http2_max_concurrent_streams must be >= 1",
                None,
                None,
            ));
        }

        for l in &srv.listens {
            match normalize_listen_addr(&l.addr) {
                Ok(norm) => {
                    if l.default_server {
                        meta.default_server_spans.push((norm, dummy_span));
                    }
                }
                Err(msg) => {
                    diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
                }
            }
            if let Some(b) = l.backlog
                && b <= 0
            {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid listen backlog '{b}': expected > 0"),
                    None,
                    None,
                ));
            }
            if let Some(sk) = &l.so_keepalive
                && let Err(msg) = validate_so_keepalive(sk)
            {
                diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
            }
        }

        for sn in &srv.server_names {
            if let Some(pat) = sn.strip_prefix('~') {
                validate_regex_ir(pat, false, "server_name", &mut diagnostics);
            }
        }

        for proto in &srv.ssl.protocols {
            if matches!(
                proto.as_str(),
                "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3"
            ) {
                meta.ssl_protocol_tokens.push((proto.clone(), dummy_span));
            } else {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("unknown TLS protocol '{proto}' in ssl.protocols"),
                    None,
                    None,
                ));
            }
        }
        if let Some(vc) = &srv.ssl.verify_client
            && !matches!(vc.as_str(), "on" | "off" | "optional" | "optional_no_ca")
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid ssl.verify_client '{vc}'"),
                None,
                None,
            ));
        }

        validate_access_rules_ir(&srv.access_rules, &mut diagnostics);
        for lr in &srv.limit_reqs {
            meta.limit_req_refs.push((lr.zone.clone(), dummy_span));
        }
        for lc in &srv.limit_conns {
            if lc.number == 0 {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    "limit_conn number must be >= 1",
                    None,
                    None,
                ));
            }
            meta.limit_conn_refs.push((lc.zone.clone(), dummy_span));
        }
        for (var, _) in &srv.set_vars {
            validate_var_ident_ir(var, "set", &mut diagnostics);
        }
        validate_rewrites_ir(&srv.rewrites, &mut diagnostics);
        validate_if_blocks_ir(&srv.if_blocks, &mut diagnostics);
        if let Some(ret) = &srv.return_directive
            && ret.status > 999
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid return status '{}': expected 0..=999", ret.status),
                None,
                None,
            ));
        }
        validate_error_pages_ir(&srv.error_pages, &mut diagnostics);
        if let Some(waf) = &srv.waf {
            validate_waf_ir(waf, &mut diagnostics);
        }
        validate_compression_ext_ir(&srv.compression_ext, &mut diagnostics);
        if srv.proxy_cache_min_uses == 0 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "server.proxy_cache_min_uses must be >= 1",
                None,
                None,
            ));
        }
        validate_waf_location_ir(&srv.waf_location, &mut diagnostics);
        validate_auth_and_wasm_ir(
            srv.auth_basic.as_ref(),
            srv.auth_jwt.as_ref(),
            srv.auth_apikey.as_ref(),
            srv.auth_hmac.as_ref(),
            &srv.wasm_filters,
            &mut diagnostics,
        );
        validate_compat_features_ir(
            srv.valid_referers.as_ref(),
            &srv.dav,
            &srv.add_trailers,
            &mut diagnostics,
        );

        // Iteratively traverse locations & nested_locations bounded by MAX_MERGED_BLOCK_DEPTH
        let mut stack: Vec<(&[LocationConfig], bool, usize)> = vec![(&srv.locations, false, 0)];
        while let Some((locs, is_nested, depth)) = stack.pop() {
            if !locs.is_empty() {
                let group = locs
                    .iter()
                    .map(|l| (l.modifier, l.pattern.clone(), dummy_span))
                    .collect();
                meta.sibling_location_groups.push(group);
            }

            for loc in locs {
                validate_single_location_ir(loc, is_nested, &mut meta, &mut diagnostics);
                if !loc.nested_locations.is_empty() {
                    let next_depth = depth.saturating_add(1);
                    if next_depth >= MAX_MERGED_BLOCK_DEPTH {
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0006,
                            format!(
                                "nested location depth exceeds maximum limit of {MAX_MERGED_BLOCK_DEPTH}"
                            ),
                            None,
                            None,
                        ));
                    } else {
                        stack.push((&loc.nested_locations, true, next_depth));
                    }
                }
            }
        }
    }

    validate_and_lint(config, &meta, &mut diagnostics);
    diagnostics
}

fn validate_single_location_ir(
    loc: &LocationConfig,
    is_nested: bool,
    meta: &mut ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let dummy_span = SourceSpan::default();

    if loc.modifier == LocationModifier::Named {
        if is_nested {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0101,
                format!(
                    "named location '{}' must be declared at 'server' level, not nested",
                    loc.pattern
                ),
                None,
                None,
            ));
        }
        if !loc.pattern.starts_with('@') || loc.pattern.len() < 2 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "named location pattern '{}' must start with '@' and have a non-empty name",
                    loc.pattern
                ),
                None,
                None,
            ));
        }
        if !loc.nested_locations.is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0101,
                "nested 'location' blocks are not allowed inside a named '@location'",
                None,
                None,
            ));
        }
        if loc.static_files.alias.is_some() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0101,
                "directive 'alias' cannot be used inside a named '@location'",
                None,
                None,
            ));
        }
    }

    if loc.modifier == LocationModifier::Matchit && !loc.pattern.starts_with('/') {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "matchit route pattern '{}' must start with '/'",
                loc.pattern
            ),
            None,
            None,
        ));
    }

    if matches!(
        loc.modifier,
        LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
    ) {
        let ci = loc.modifier == LocationModifier::RegexCaseInsensitive;
        validate_regex_ir(&loc.pattern, ci, "location", diagnostics);
    }

    if loc.static_files.root.is_some() && loc.static_files.alias.is_some() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "location '{}' cannot configure both 'root' and 'alias'",
                loc.pattern
            ),
            None,
            None,
        ));
    }

    if let Some(ver) = &loc.proxy_http_version
        && !matches!(ver.as_str(), "1.0" | "1.1" | "2")
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid proxy_http_version '{ver}'"),
            None,
            None,
        ));
    }

    if let Some(gp) = &loc.grpc_pass
        && let Err(msg) = validate_grpc_pass_target(gp)
    {
        diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
    }

    if let Some(fcgi) = &loc.fastcgi {
        if fcgi.pass.trim().is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "fastcgi.pass cannot be empty",
                None,
                None,
            ));
        }
        if let Some(split_pat) = &fcgi.split_path_info {
            validate_regex_ir(split_pat, false, "fastcgi_split_path_info", diagnostics);
        }
    }
    if let Some(zone) = &loc.fastcgi_ext.cache {
        meta.fastcgi_cache_refs.push((zone.clone(), dummy_span));
    }

    if let Some(zone) = &loc.proxy_cache {
        meta.proxy_cache_refs.push((zone.clone(), dummy_span));
    }
    meta.location_checks.push(LocationCheckMeta {
        modifier: loc.modifier,
        pattern: loc.pattern.clone(),
        proxy_pass: loc.proxy_pass.as_ref().map(|p| (p.clone(), dummy_span)),
    });

    validate_access_rules_ir(&loc.access_rules, diagnostics);

    if let Some(le) = &loc.limit_except {
        if le.methods.is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0102,
                "limit_except requires at least one HTTP method",
                None,
                None,
            ));
        }
        for m in &le.methods {
            if !matches!(
                m.as_str(),
                "GET"
                    | "HEAD"
                    | "POST"
                    | "PUT"
                    | "DELETE"
                    | "MKCOL"
                    | "COPY"
                    | "MOVE"
                    | "OPTIONS"
                    | "PROPFIND"
                    | "PROPPATCH"
                    | "LOCK"
                    | "UNLOCK"
                    | "PATCH"
            ) {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("unknown HTTP method '{m}' in limit_except"),
                    None,
                    None,
                ));
            }
        }
        validate_access_rules_ir(&le.access_rules, diagnostics);
        if let Some(le_pp) = &le.proxy_pass {
            meta.location_checks.push(LocationCheckMeta {
                modifier: loc.modifier,
                pattern: loc.pattern.clone(),
                proxy_pass: Some((le_pp.clone(), dummy_span)),
            });
        }
    }

    for lr in &loc.limit_reqs {
        meta.limit_req_refs.push((lr.zone.clone(), dummy_span));
    }
    for lc in &loc.limit_conns {
        if lc.number == 0 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "limit_conn number must be >= 1",
                None,
                None,
            ));
        }
        meta.limit_conn_refs.push((lc.zone.clone(), dummy_span));
    }
    for (var, _) in &loc.set_vars {
        validate_var_ident_ir(var, "set", diagnostics);
    }
    validate_rewrites_ir(&loc.rewrites, diagnostics);
    validate_if_blocks_ir(&loc.if_blocks, diagnostics);
    if let Some(ret) = &loc.return_directive
        && ret.status > 999
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid return status '{}': expected 0..=999", ret.status),
            None,
            None,
        ));
    }
    validate_error_pages_ir(&loc.error_pages, diagnostics);
    if let Some(waf) = &loc.waf {
        validate_waf_ir(waf, diagnostics);
    }
    validate_compression_ext_ir(&loc.compression_ext, diagnostics);
    if loc.proxy_cache_min_uses == 0 {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "location.proxy_cache_min_uses must be >= 1",
            None,
            None,
        ));
    }
    validate_waf_location_ir(&loc.waf_location, diagnostics);
    validate_auth_and_wasm_ir(
        loc.auth_basic.as_ref(),
        loc.auth_jwt.as_ref(),
        loc.auth_apikey.as_ref(),
        loc.auth_hmac.as_ref(),
        &loc.wasm_filters,
        diagnostics,
    );
    validate_compat_features_ir(
        loc.valid_referers.as_ref(),
        &loc.dav,
        &loc.add_trailers,
        diagnostics,
    );
}

fn validate_access_rules_ir(rules: &[AccessRule], diagnostics: &mut Vec<Diagnostic>) {
    for rule in rules {
        let val = match rule {
            AccessRule::Allow(v) | AccessRule::Deny(v) => v.as_str(),
        };
        if val != "all" && val != "unix:" && parse_cidr_or_ip(val).is_err() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid IP address or CIDR '{val}' in access_rules"),
                None,
                None,
            ));
        }
    }
}

fn validate_waf_ir(waf: &WafConfig, diagnostics: &mut Vec<Diagnostic>) {
    if waf.anomaly_threshold == 0 {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "waf.anomaly_threshold must be >= 1",
            None,
            None,
        ));
    }
    if let Some(jsc) = &waf.js_challenge {
        if jsc.difficulty > 32 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "invalid js_challenge.difficulty '{}': expected 0..=32",
                    jsc.difficulty
                ),
                None,
                None,
            ));
        }
        if let Some(sf) = &jsc.secret_file
            && sf.expose().trim().is_empty()
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "js_challenge.secret_file path cannot be empty",
                None,
                None,
            ));
        }
        if let Some(sec) = &jsc.secret
            && (sec.expose().trim().is_empty() || sec.expose() == "[REDACTED]")
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "js_challenge.secret cannot be empty or '[REDACTED]'",
                None,
                None,
            ));
        }
    }
}

fn validate_var_ident_ir(ident: &str, directive: &str, diagnostics: &mut Vec<Diagnostic>) {
    if ident.is_empty() || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid variable identifier '{ident}' in '{directive}'"),
            None,
            None,
        ));
    }
}

fn validate_rewrites_ir(rewrites: &[RewriteRule], diagnostics: &mut Vec<Diagnostic>) {
    for rw in rewrites {
        validate_regex_ir(&rw.pattern, false, "rewrite", diagnostics);
    }
}

fn validate_if_blocks_ir(if_blocks: &[IfBlockConfig], diagnostics: &mut Vec<Diagnostic>) {
    for ib in if_blocks {
        if let IfCondition::RegexMatch {
            pattern,
            case_insensitive,
            ..
        } = &ib.condition
        {
            validate_regex_ir(pattern, *case_insensitive, "if", diagnostics);
        }
        for (var, _) in &ib.set_vars {
            validate_var_ident_ir(var, "set", diagnostics);
        }
        validate_rewrites_ir(&ib.rewrites, diagnostics);
        if let Some(ret) = &ib.return_directive
            && ret.status > 999
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid return status '{}': expected 0..=999", ret.status),
                None,
                None,
            ));
        }
    }
}

fn validate_error_pages_ir(
    error_pages: &[crate::ErrorPageDirective],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for ep in error_pages {
        if ep.codes.is_empty() || ep.codes.iter().any(|c| !(300..=599).contains(c)) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "error_page requires status codes in 300..=599",
                None,
                None,
            ));
        }
        if let Some(rc) = ep.response_code
            && !(100..=599).contains(&rc)
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid error_page response_code '{rc}'"),
                None,
                None,
            ));
        }
    }
}

fn validate_regex_ir(
    pattern: &str,
    case_insensitive: bool,
    directive: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Err(err) = regex::RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(MAX_REGEX_SIZE_LIMIT)
        .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
        .build()
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid regular expression '{pattern}' in '{directive}': {err}"),
            None,
            Some(crate::lower::regex_error_help(pattern, directive, &err)),
        ));
    }
}

fn check_proxy_redirect_and_cookie_regexes(
    config: &NginoraConfig,
    diagnostics: &mut Vec<Diagnostic>,
) {
    validate_proxy_redirect_rules_ir(&config.http.proxy_redirect_rules, diagnostics);
    validate_proxy_cookie_ir(
        &config.http.proxy_cookie_domains,
        &config.http.proxy_cookie_paths,
        &config.http.proxy_cookie_flags,
        diagnostics,
    );
    for srv in &config.http.servers {
        validate_proxy_redirect_rules_ir(&srv.proxy_redirect_rules, diagnostics);
        validate_proxy_cookie_ir(
            &srv.proxy_cookie_domains,
            &srv.proxy_cookie_paths,
            &srv.proxy_cookie_flags,
            diagnostics,
        );
        let mut stack: Vec<(&[LocationConfig], usize)> = vec![(&srv.locations, 0)];
        while let Some((locs, depth)) = stack.pop() {
            for loc in locs {
                validate_proxy_redirect_rules_ir(&loc.proxy_redirect_rules, diagnostics);
                validate_proxy_cookie_ir(
                    &loc.proxy_cookie_domains,
                    &loc.proxy_cookie_paths,
                    &loc.proxy_cookie_flags,
                    diagnostics,
                );
                if !loc.nested_locations.is_empty() && depth < MAX_MERGED_BLOCK_DEPTH {
                    stack.push((&loc.nested_locations, depth.saturating_add(1)));
                }
            }
        }
    }
}

fn check_aggregate_regex_sets(config: &NginoraConfig, diagnostics: &mut Vec<Diagnostic>) {
    // 1. Aggregate `server_name ~...` RegexSet grouped per listener address.
    let mut vhost_patterns_by_listen: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for srv in &config.http.servers {
        let srv_regexes: Vec<String> = srv
            .server_names
            .iter()
            .filter_map(|sn| sn.strip_prefix('~').map(|pat| format!("(?i:{pat})")))
            .collect();
        if srv_regexes.is_empty() {
            continue;
        }
        if srv.listens.is_empty() {
            vhost_patterns_by_listen
                .entry("_default".to_owned())
                .or_default()
                .extend(srv_regexes);
        } else {
            for l in &srv.listens {
                vhost_patterns_by_listen
                    .entry(l.addr.clone())
                    .or_default()
                    .extend(srv_regexes.iter().cloned());
            }
        }
    }
    for (addr, patterns) in vhost_patterns_by_listen {
        let valid_patterns: Vec<String> = patterns
            .into_iter()
            .filter(|p| {
                regex::RegexBuilder::new(p)
                    .size_limit(MAX_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
                    .build()
                    .is_ok()
            })
            .collect();
        if !valid_patterns.is_empty()
            && let Err(err) = regex::RegexSetBuilder::new(&valid_patterns)
                .size_limit(MAX_REGEX_SET_SIZE_LIMIT)
                .dfa_size_limit(MAX_REGEX_SET_DFA_SIZE_LIMIT)
                .build()
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "aggregate server_name regex set on listener '{addr}' exceeds compiled size limits or is invalid: {err}"
                ),
                None,
                None,
            ));
        }
    }

    // 2. Aggregate `location ~` / `~*` RegexSet per location scope.
    for srv in &config.http.servers {
        let mut stack: Vec<(&[LocationConfig], usize)> = vec![(&srv.locations, 0)];
        while let Some((locs, depth)) = stack.pop() {
            let mut patterns = Vec::new();
            for loc in locs {
                match loc.modifier {
                    LocationModifier::RegexCaseSensitive => patterns.push(loc.pattern.clone()),
                    LocationModifier::RegexCaseInsensitive => {
                        patterns.push(format!("(?i:{})", loc.pattern));
                    }
                    _ => {}
                }
                if !loc.nested_locations.is_empty() && depth < MAX_MERGED_BLOCK_DEPTH {
                    stack.push((&loc.nested_locations, depth.saturating_add(1)));
                }
            }
            let valid_patterns: Vec<String> = patterns
                .into_iter()
                .filter(|p| {
                    regex::RegexBuilder::new(p)
                        .size_limit(MAX_REGEX_SIZE_LIMIT)
                        .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .is_ok()
                })
                .collect();
            if !valid_patterns.is_empty()
                && let Err(err) = regex::RegexSetBuilder::new(&valid_patterns)
                    .size_limit(MAX_REGEX_SET_SIZE_LIMIT)
                    .dfa_size_limit(MAX_REGEX_SET_DFA_SIZE_LIMIT)
                    .build()
            {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "aggregate location regex set exceeds compiled size limits or is invalid: {err}"
                    ),
                    None,
                    None,
                ));
            }
        }
    }

    // 3. Aggregate `map` `~` / `~*` BytesRegexSet per map block across `http {}` and `stream {}`.
    for m in config
        .http
        .maps
        .iter()
        .chain(config.stream.iter().flat_map(|s| s.maps.iter()))
    {
        let mut patterns = Vec::new();
        for (key, _) in &m.entries {
            if key.starts_with('\\') {
                continue;
            }
            if let Some(pat) = key.strip_prefix("~*") {
                patterns.push(format!("(?i:{pat})"));
            } else if let Some(pat) = key.strip_prefix('~') {
                patterns.push(pat.to_owned());
            }
        }
        if !patterns.is_empty()
            && let Err(err) = regex::bytes::RegexSetBuilder::new(&patterns)
                .size_limit(MAX_REGEX_SET_SIZE_LIMIT)
                .dfa_size_limit(MAX_REGEX_SET_DFA_SIZE_LIMIT)
                .build()
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "aggregate map '${}' regex set exceeds compiled size limits or is invalid: {err}",
                    m.target
                ),
                None,
                None,
            ));
        }
    }
}

fn validate_upstream_map(
    upstreams: &BTreeMap<String, UpstreamConfig>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Err(message) = crate::validate_upstream_runtime_limits(upstreams) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            message,
            None,
            None,
        ));
    }
    for (up_name, up) in upstreams {
        if up.servers.is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("upstream '{up_name}' must declare at least one 'server'"),
                None,
                None,
            ));
        }
        for srv in &up.servers {
            if let Err(msg) = validate_upstream_peer_addr(&srv.addr) {
                diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
            }
            if srv.weight == 0 {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "upstream '{up_name}' server '{}' weight must be >= 1",
                        srv.addr
                    ),
                    None,
                    None,
                ));
            }
        }
        if let Some(hc) = &up.health_check
            && (hc.rise == 0 || hc.fall == 0)
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("upstream '{up_name}' health_check rise and fall must be >= 1"),
                None,
                None,
            ));
        }
    }
}

fn validate_compression_ext_ir(ext: &CompressionExtConfig, diagnostics: &mut Vec<Diagnostic>) {
    if !(1..=11).contains(&ext.brotli_comp_level) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid brotli_comp_level '{}': expected 1..=11",
                ext.brotli_comp_level
            ),
            None,
            None,
        ));
    }
    if !(1..=21).contains(&ext.zstd_comp_level) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid zstd_comp_level '{}': expected 1..=21",
                ext.zstd_comp_level
            ),
            None,
            None,
        ));
    }
}

fn validate_proxy_redirect_rules_ir(
    rules: &[ProxyRedirectRule],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for rule in rules {
        if let ProxyRedirectRule::Regex {
            pattern,
            case_insensitive,
            ..
        } = rule
        {
            validate_regex_ir(pattern, *case_insensitive, "proxy_redirect", diagnostics);
        }
    }
}

fn validate_proxy_cookie_ir(
    domains: &[ProxyCookieRewriteRule],
    paths: &[ProxyCookieRewriteRule],
    flags: &[ProxyCookieFlagRule],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for rule in domains {
        if rule.is_regex {
            validate_regex_ir(
                &rule.pattern,
                rule.case_insensitive,
                "proxy_cookie_domain",
                diagnostics,
            );
        }
    }
    for rule in paths {
        if rule.is_regex {
            validate_regex_ir(
                &rule.pattern,
                rule.case_insensitive,
                "proxy_cookie_path",
                diagnostics,
            );
        }
    }
    for rule in flags {
        if rule.is_regex {
            validate_regex_ir(
                &rule.cookie,
                rule.case_insensitive,
                "proxy_cookie_flags",
                diagnostics,
            );
        }
    }
}

fn validate_waf_location_ir(waf_loc: &WafLocationConfig, diagnostics: &mut Vec<Diagnostic>) {
    if !(1..=4).contains(&waf_loc.paranoia_level) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid WAF paranoia_level '{}': expected 1..=4",
                waf_loc.paranoia_level
            ),
            None,
            None,
        ));
    }
    if waf_loc.flood_threshold_rps == Some(0) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "WAF flood_threshold_rps must be >= 1",
            None,
            None,
        ));
    }
    for code in waf_loc
        .allow_countries
        .iter()
        .chain(waf_loc.deny_countries.iter())
    {
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid ISO 3166-1 alpha-2 country code '{code}'"),
                None,
                None,
            ));
        }
    }
    for asn in waf_loc.allow_asns.iter().chain(waf_loc.deny_asns.iter()) {
        if *asn == 0 {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "ASN number must be >= 1",
                None,
                None,
            ));
        }
    }
}

fn validate_auth_and_wasm_ir(
    basic: Option<&AuthBasicConfig>,
    jwt: Option<&AuthJwtConfig>,
    apikey: Option<&AuthApiKeyConfig>,
    hmac: Option<&AuthHmacConfig>,
    wasm_filters: &[WasmFilterConfig],
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Some(b) = basic
        && let Some(realm) = &b.realm
        && realm.trim().is_empty()
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "auth_basic realm cannot be empty",
            None,
            None,
        ));
    }
    if let Some(j) = jwt {
        if let Some(realm) = &j.realm
            && realm.trim().is_empty()
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "auth_jwt realm cannot be empty",
                None,
                None,
            ));
        }
        if let Some(sec) = &j.secret
            && (sec.expose().trim().is_empty() || sec.expose() == "[REDACTED]")
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "auth_jwt.secret cannot be empty or '[REDACTED]'",
                None,
                None,
            ));
        }
        if let Some(uri) = &j.jwks_uri
            && let Err(msg) = validate_outbound_https_url(uri, "auth_jwt_jwks_uri", false)
        {
            diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
        }
        if let Some(alg) = &j.alg
            && !matches!(
                alg.as_str(),
                "HS256"
                    | "HS384"
                    | "HS512"
                    | "RS256"
                    | "RS384"
                    | "RS512"
                    | "ES256"
                    | "ES384"
                    | "EdDSA"
            )
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("unsupported or insecure auth_jwt_alg '{alg}'"),
                None,
                None,
            ));
        }
    }
    if let Some(ak) = apikey {
        for tok in &ak.clients {
            let exposed = tok.expose();
            if exposed == "[REDACTED]"
                || exposed.is_empty()
                || exposed.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    "auth_apikey.clients cannot contain empty, '[REDACTED]', or whitespace/control tokens",
                    None,
                    None,
                ));
            }
        }
    }
    if let Some(h) = hmac {
        if let Some(sec) = &h.secret
            && (sec.expose().trim().is_empty() || sec.expose() == "[REDACTED]")
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "auth_hmac.secret cannot be empty or '[REDACTED]'",
                None,
                None,
            ));
        }
        if let Some(alg) = &h.alg
            && !matches!(
                alg.to_ascii_lowercase().as_str(),
                "sha256" | "sha384" | "sha512" | "hmac-sha256" | "hmac-sha384" | "hmac-sha512"
            )
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid auth_hmac_alg '{alg}'"),
                None,
                None,
            ));
        }
    }
    for wf in wasm_filters {
        if wf.path.trim().is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "wasm_filter path cannot be empty",
                None,
                None,
            ));
        }
        if let Some(cfg) = &wf.config
            && let Err(err) = serde_json::from_str::<serde_json::Value>(cfg)
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "invalid JSON in wasm_filter config for '{}': {err}",
                    wf.path
                ),
                None,
                None,
            ));
        }
    }
}

fn validate_maps_ir(maps: &[crate::MapConfig], diagnostics: &mut Vec<Diagnostic>) {
    for m in maps {
        validate_var_ident_ir(&m.target, "map", diagnostics);
        for (key, _) in &m.entries {
            if key.starts_with('\\') {
                continue;
            }
            if let Some(pat) = key.strip_prefix("~*") {
                validate_regex_ir(pat, true, "map", diagnostics);
            } else if let Some(pat) = key.strip_prefix('~') {
                validate_regex_ir(pat, false, "map", diagnostics);
            }
        }
    }
}

fn validate_stream_ir(stream: &StreamConfig, diagnostics: &mut Vec<Diagnostic>) {
    validate_upstream_map(&stream.upstreams, diagnostics);
    validate_maps_ir(&stream.maps, diagnostics);
    for srv in &stream.servers {
        for l in &srv.listens {
            if let Err(msg) = normalize_listen_addr(&l.addr) {
                diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
            }
        }
        if let Some(pp) = &srv.proxy_pass {
            let trimmed = pp.trim();
            if trimmed.is_empty() {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    "stream server proxy_pass cannot be empty",
                    None,
                    None,
                ));
            } else if !contains_unescaped_var(trimmed)
                && let Err(msg) = validate_upstream_peer_addr(trimmed)
            {
                diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
            }
        }
        validate_access_rules_ir(&srv.access_rules, diagnostics);
    }
}

fn validate_cluster_ir(cluster: &ClusterConfig, diagnostics: &mut Vec<Diagnostic>) {
    if let Some(sec) = &cluster.secret
        && (sec.expose().trim().is_empty() || sec.expose() == "[REDACTED]")
    {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "cluster.secret cannot be empty or '[REDACTED]'",
            None,
            None,
        ));
    }
    for node in &cluster.nodes {
        if !node.starts_with("http://") && !node.starts_with("https://") {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid cluster node URL '{node}': expected 'http://' or 'https://'"),
                None,
                None,
            ));
        }
    }
    if cluster.sync_interval.millis == 0 {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "cluster.sync_interval must be > 0",
            None,
            None,
        ));
    }
}

pub(crate) fn validate_trailer_field_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid add_trailer header name '{name}'"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "trailer"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "authorization"
            | "www-authenticate"
            | "content-encoding"
            | "content-type"
            | "content-range"
            | "set-cookie"
            | "location"
    ) {
        return Err(format!(
            "add_trailer cannot set HTTP framing/control field '{trimmed}' (RFC 9110 §6.5.1)"
        ));
    }
    Ok(())
}

fn validate_compat_features_ir(
    valid_referers: Option<&ValidReferersConfig>,
    dav: &DavConfig,
    add_trailers: &[AddTrailerDirective],
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Some(vr) = valid_referers {
        for r in &vr.regexes {
            validate_regex_ir(
                &r.pattern,
                r.case_insensitive,
                "valid_referers",
                diagnostics,
            );
        }
    }
    if dav.access_mode > 0o777 {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid dav_access mode '{:#o}': expected <= 0o777",
                dav.access_mode
            ),
            None,
            None,
        ));
    }
    for tr in add_trailers {
        if let Err(msg) = validate_trailer_field_name(&tr.name) {
            diagnostics.push(Diagnostic::error(DiagnosticCode::E0103, msg, None, None));
        }
    }
}
