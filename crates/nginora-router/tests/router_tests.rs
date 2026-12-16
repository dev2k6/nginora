//! Comprehensive unit, conformance, and property tests for `nginora-router`.

use bytes::BytesMut;
use nginora_config::{
    FastCgiConfig, GeoConfig, HeaderDirective, HttpConfig, IfBlockConfig, IfCondition,
    ListenConfig, LocationConfig, LocationModifier, MapConfig, ReturnDirective, RewriteFlag,
    RewriteRule, ServerConfig, SplitClientsConfig, WafMode,
};
use nginora_router::{
    CompiledIfCondition, CompiledReturn, CompiledRewriteRule, HeaderTemplate, HostMatchTier,
    HttpRouter, LazyVarBag, LocationId, LocationMatchTier, LocationRouter, MAX_VAR_RENDER_BYTES,
    ProxyPassRewriter, ProxyScheme, RequestVarContext, ResolvedHeaderValue, RewriteOutcome,
    RouterError, ServerId, TemplateString, UriNormalizeError, VarEngine, VarId, VarRef, VarTables,
    VirtualHostEntry, VirtualHostRouter, compile_header_templates, is_valid_host, normalize_host,
    normalize_path, normalize_request_uri, normalize_rewritten_path, resolve_inherited_headers,
    sanitize_redirect_location, validate_and_normalize_host,
};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// 1. 5-Tier `server_name` VirtualHostRouter Tests
// ============================================================================

#[test]
fn vhost_five_tier_precedence_and_normalization() -> TestResult {
    let s0_names = vec!["_".to_owned()];
    let s1_names = vec!["api.example.com".to_owned()];
    let s2_names = vec!["*.example.com".to_owned()];
    let s3_names = vec!["*.api.example.com".to_owned()];
    let s4_names = vec!["www.example.*".to_owned()];
    let s5_names = vec!["www.*".to_owned()];
    let s6_names = vec![r"~^(?<tenant>[a-z0-9-]+)\.saas\.org$".to_owned()];
    let s7_names = vec![r"~^.*\.saas\.org$".to_owned()];
    let s8_names = vec![".dotshorthand.io".to_owned()];

    let entries = vec![
        VirtualHostEntry {
            server_id: ServerId(0),
            server_names: &s0_names,
            default_server: true,
        },
        VirtualHostEntry {
            server_id: ServerId(1),
            server_names: &s1_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(2),
            server_names: &s2_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(3),
            server_names: &s3_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(4),
            server_names: &s4_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(5),
            server_names: &s5_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(6),
            server_names: &s6_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(7),
            server_names: &s7_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(8),
            server_names: &s8_names,
            default_server: false,
        },
    ];

    let router = VirtualHostRouter::compile(&entries)?;

    // Tier 1: Exact match beats leading wildcard (case-insensitive, port & trailing dot stripped)
    let m1 = router.match_host("API.Example.COM:443");
    assert_eq!(m1.server_id, ServerId(1));
    assert_eq!(m1.tier, HostMatchTier::Exact);

    let m1_dot = router.match_host("api.example.com.");
    assert_eq!(m1_dot.server_id, ServerId(1));
    assert_eq!(m1_dot.tier, HostMatchTier::Exact);

    // Tier 2: Longest leading wildcard (`*.api.example.com` beats `*.example.com`, multi-level)
    let m2_long = router.match_host("v1.v2.api.example.com");
    assert_eq!(m2_long.server_id, ServerId(3));
    assert_eq!(m2_long.tier, HostMatchTier::LeadingWildcard);

    let m2_short = router.match_host("a.b.example.com");
    assert_eq!(m2_short.server_id, ServerId(2));
    assert_eq!(m2_short.tier, HostMatchTier::LeadingWildcard);

    // Leading wildcard `*.example.com` MUST NOT match bare `example.com`
    let m2_bare = router.match_host("example.com");
    assert_eq!(m2_bare.server_id, ServerId(0));
    assert_eq!(m2_bare.tier, HostMatchTier::DefaultServer);

    // Leading wildcard beats trailing wildcard (Tier 2 > Tier 3)
    let m2_vs_3 = router.match_host("www.example.com");
    assert_eq!(m2_vs_3.server_id, ServerId(2));
    assert_eq!(m2_vs_3.tier, HostMatchTier::LeadingWildcard);

    // `.dotshorthand.io` matches BOTH exact (Tier 1) and subdomains (Tier 2)
    let m_dot_exact = router.match_host("dotshorthand.io");
    assert_eq!(m_dot_exact.server_id, ServerId(8));
    assert_eq!(m_dot_exact.tier, HostMatchTier::Exact);

    let m_dot_sub = router.match_host("x.y.dotshorthand.io");
    assert_eq!(m_dot_sub.server_id, ServerId(8));
    assert_eq!(m_dot_sub.tier, HostMatchTier::LeadingWildcard);

    // Tier 3: Longest trailing wildcard (`www.example.*` beats `www.*`)
    let m3_long = router.match_host("www.example.co.uk");
    assert_eq!(m3_long.server_id, ServerId(4));
    assert_eq!(m3_long.tier, HostMatchTier::TrailingWildcard);

    let m3_short = router.match_host("www.other.net");
    assert_eq!(m3_short.server_id, ServerId(5));
    assert_eq!(m3_short.tier, HostMatchTier::TrailingWildcard);

    // Tier 4: Regex in strict declaration order + named capture extraction
    let m4 = router.match_host("acme-corp.saas.org:8443");
    assert_eq!(m4.server_id, ServerId(6));
    assert_eq!(m4.tier, HostMatchTier::Regex);
    assert_eq!(m4.captures.first().map(Box::as_ref), Some("acme-corp"));
    assert_eq!(
        m4.named_captures
            .first()
            .map(|(k, v)| (k.as_ref(), v.as_ref())),
        Some(("tenant", "acme-corp"))
    );

    // Multi-level subdomain falls through first regex to second regex in order
    let m4_second = router.match_host("a.b.saas.org");
    assert_eq!(m4_second.server_id, ServerId(7));
    assert_eq!(m4_second.tier, HostMatchTier::Regex);

    // Tier 5: Default server fallback + fast path
    let m5 = router.match_host_fast("unknown.invalid");
    assert_eq!(m5.server_id, ServerId(0));
    assert_eq!(m5.tier, HostMatchTier::DefaultServer);

    // IPv6 host normalization
    assert_eq!(normalize_host("[::1]:8080"), "[::1]");
    assert_eq!(normalize_host("Example.ORG:80"), "example.org");
    Ok(())
}

#[test]
fn vhost_rejects_duplicate_default_server() {
    let names = vec!["a.example.com".to_owned()];
    let entries = vec![
        VirtualHostEntry {
            server_id: ServerId(0),
            server_names: &names,
            default_server: true,
        },
        VirtualHostEntry {
            server_id: ServerId(1),
            server_names: &names,
            default_server: true,
        },
    ];
    let err = VirtualHostRouter::compile(&entries);
    assert_eq!(err.err(), Some(RouterError::DuplicateDefaultServer));
}

// ============================================================================
// 2. 5-Tier Hybrid `location` Router + `matchit` + Nested + `@named`
// ============================================================================

fn loc(modifier: LocationModifier, pattern: &str) -> LocationConfig {
    LocationConfig {
        modifier,
        pattern: pattern.to_owned(),
        ..LocationConfig::default()
    }
}

#[test]
fn location_five_tier_precedence_matchit_nested_and_named() -> TestResult {
    let mut nested_parent = loc(LocationModifier::Prefix, "/admin/");
    nested_parent.nested_locations = vec![
        loc(LocationModifier::Exact, "/admin/ping"),
        loc(
            LocationModifier::RegexCaseSensitive,
            r"^/admin/users/(\d+)$",
        ),
    ];

    let locations = vec![
        loc(LocationModifier::Prefix, "/"),                           // 0
        loc(LocationModifier::Exact, "/health"),                      // 1
        loc(LocationModifier::Prefix, "/api/"),                       // 2
        loc(LocationModifier::PreferentialPrefix, "/static/"),        // 3
        loc(LocationModifier::RegexCaseInsensitive, r"\.(png|jpg)$"), // 4
        loc(LocationModifier::RegexCaseSensitive, r"^/api/v(\d+)/(.+)$"), // 5
        loc(
            LocationModifier::Matchit,
            "/v1/tenants/{tenant_id}/items/{*rest}",
        ), // 6
        loc(LocationModifier::Named, "@fallback"),                    // 7
        nested_parent,                                                // 8 (children 9, 10)
    ];

    let router = LocationRouter::compile(&locations)?;

    // Step 1: Exact `=` beats everything
    let m_exact = router
        .match_location("/health")
        .ok_or("expected exact match")?;
    assert_eq!(m_exact.location_id, LocationId(1));
    assert_eq!(m_exact.tier, LocationMatchTier::Exact);

    // Step 3: Preferential prefix `^~` skips regexes (even `.png`!)
    let m_pref = router
        .match_location("/static/logo.png")
        .ok_or("expected ^~ match")?;
    assert_eq!(m_pref.location_id, LocationId(3));
    assert_eq!(m_pref.tier, LocationMatchTier::PreferentialPrefix);

    // Step 3.5: Parameterized `~matchit` route extracts `$route_param_*`
    let m_matchit = router
        .match_location("/v1/tenants/t42/items/books/rust")
        .ok_or("expected matchit match")?;
    assert_eq!(m_matchit.location_id, LocationId(6));
    assert_eq!(m_matchit.tier, LocationMatchTier::Matchit);
    assert!(
        m_matchit
            .route_params
            .iter()
            .any(|(k, v)| k.as_ref() == "tenant_id" && v.as_ref() == "t42")
    );
    assert!(
        m_matchit
            .route_params
            .iter()
            .any(|(k, v)| k.as_ref() == "rest" && v.as_ref() == "books/rust")
    );

    // Step 4: Declaration-ordered `~*` (4) beats later `~` (5) when both match!
    let m_regex_first = router
        .match_location("/api/v2/photo.PNG")
        .ok_or("expected case-insensitive regex match")?;
    assert_eq!(m_regex_first.location_id, LocationId(4));
    assert_eq!(m_regex_first.tier, LocationMatchTier::Regex);
    assert_eq!(m_regex_first.captures.first().map(Box::as_ref), Some("PNG"));

    // Step 4: Second regex matches non-image `/api/v2/orders` and extracts `$1`, `$2`
    let m_regex_second = router
        .match_location("/api/v2/orders")
        .ok_or("expected regex 5 match")?;
    assert_eq!(m_regex_second.location_id, LocationId(5));
    assert_eq!(m_regex_second.tier, LocationMatchTier::Regex);
    assert_eq!(m_regex_second.captures.first().map(Box::as_ref), Some("2"));
    assert_eq!(
        m_regex_second.captures.get(1).map(Box::as_ref),
        Some("orders")
    );

    // Step 5: Longest prefix fallback (`/api/` beats `/`)
    let m_prefix = router
        .match_location("/api/status")
        .ok_or("expected /api/ prefix")?;
    assert_eq!(m_prefix.location_id, LocationId(2));
    assert_eq!(m_prefix.tier, LocationMatchTier::Prefix);

    // Nested location recursion inside `/admin/`
    let m_nested_exact = router
        .match_location("/admin/ping")
        .ok_or("expected nested exact")?;
    assert_eq!(m_nested_exact.location_id, LocationId(9));
    assert_eq!(m_nested_exact.tier, LocationMatchTier::Exact);

    let m_nested_re = router
        .match_location("/admin/users/99")
        .ok_or("expected nested regex")?;
    assert_eq!(m_nested_re.location_id, LocationId(10));
    assert_eq!(m_nested_re.captures.first().map(Box::as_ref), Some("99"));

    // Unmatched child inside `/admin/` falls back to parent `/admin/`
    let m_nested_parent = router
        .match_location("/admin/dashboard")
        .ok_or("expected parent /admin/")?;
    assert_eq!(m_nested_parent.location_id, LocationId(8));
    assert_eq!(m_nested_parent.tier, LocationMatchTier::Prefix);

    // `@named` location lookup
    let m_named = router
        .match_named("@fallback")
        .ok_or("expected @fallback")?;
    assert_eq!(m_named.location_id, LocationId(7));
    assert_eq!(m_named.tier, LocationMatchTier::Named);

    Ok(())
}

// ============================================================================
// 3. ALL 16 Normative `proxy_pass` URI Rewriting Cases
// ============================================================================

fn run_proxy_pass_case(
    modifier: LocationModifier,
    loc_pattern: &str,
    proxy_pass: &str,
    raw_request_uri: &str,
    extra_vars: &[(&str, &str)],
    captures: &[&str],
    uri_rewritten_by_break: Option<&str>,
) -> Result<(String, String, bool), RouterError> {
    let compiled = ProxyPassRewriter::compile(proxy_pass, modifier, loc_pattern)?;
    let normalized = normalize_request_uri(raw_request_uri, true)?;
    let tables = VarTables::default();
    let ctx = RequestVarContext {
        method: "GET",
        scheme: "http",
        host: "example.com",
        http_host: "example.com",
        uri: &normalized.uri,
        request_uri: raw_request_uri,
        args: &normalized.args,
        server_protocol: "HTTP/1.1",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    for (k, v) in extra_vars {
        bag.set_var(k, *v);
    }
    if !captures.is_empty() {
        bag.set_captures(captures.iter().map(|s| (*s).into()).collect());
    }
    let was_break = if let Some(new_uri) = uri_rewritten_by_break {
        bag.set_uri(new_uri.to_owned());
        true
    } else {
        false
    };
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);
    let resolved = ProxyPassRewriter::rewrite(&compiled, raw_request_uri, &mut engine, was_break)?;
    let uri_str = String::from_utf8_lossy(&resolved.upstream_uri).into_owned();
    Ok((resolved.authority, uri_str, resolved.is_dynamic_host))
}

#[test]
fn proxy_pass_all_16_normative_cases() -> TestResult {
    // Case 1: `location /api/` + `proxy_pass http://up;` + `GET /api/v1/users?a=1` -> `/api/v1/users?a=1`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up",
        "/api/v1/users?a=1",
        &[],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("up", "/api/v1/users?a=1", false)
    );

    // Case 2: `location /api/` + `proxy_pass http://up/;` + `GET /api/v1/users?a=1` -> `/v1/users?a=1`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/",
        "/api/v1/users?a=1",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v1/users?a=1");

    // Case 3: `location /api/` + `proxy_pass http://up/v2/;` + `GET /api/users` -> `/v2/users`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/v2/",
        "/api/users",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v2/users");

    // Case 4: `location /api` + `proxy_pass http://up/v2/;` + `GET /api/users` -> `/v2//users`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api",
        "http://up/v2/",
        "/api/users",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v2//users");

    // Case 5: `location /api/` + `proxy_pass http://up/v2;` + `GET /api/users` -> `/v2users`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/v2",
        "/api/users",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v2users");

    // Case 6: `location = /health` + `proxy_pass http://up/status;` + `GET /health` -> `/status`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Exact,
        "/health",
        "http://up/status",
        "/health",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/status");

    // Case 7: `location /api/` + `proxy_pass http://up;` + `GET /api/a%2Fb/c` -> `/api/a%2Fb/c` (raw preserved!)
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up",
        "/api/a%2Fb/c",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/api/a%2Fb/c");

    // Case 8: `location /api/` + `proxy_pass http://up/;` + `GET /api/a%2Fb/c` -> `/a/b/c` (decoded!)
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/",
        "/api/a%2Fb/c",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/a/b/c");

    // Case 9: `location ~ ^/api/(.*)$` + `proxy_pass http://up;` + `GET /api/foo` -> `/api/foo`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::RegexCaseSensitive,
        r"^/api/(.*)$",
        "http://up",
        "/api/foo",
        &[],
        &["foo"],
        None,
    )?;
    assert_eq!(uri, "/api/foo");

    // Case 10: `location ~ ^/api/(.*)$` + `proxy_pass http://up/bar;` -> Compile Error (NGN-E0120)
    let err10 = ProxyPassRewriter::compile(
        "http://up/bar",
        LocationModifier::RegexCaseSensitive,
        r"^/api/(.*)$",
    );
    assert!(matches!(
        err10,
        Err(RouterError::ProxyPassUriInRegexLocation { .. })
    ));

    // Case 11: `location @fallback` + `proxy_pass http://up/bar;` -> Compile Error (NGN-E0121)
    let err11 = ProxyPassRewriter::compile("http://up/bar", LocationModifier::Named, "@fallback");
    assert!(matches!(
        err11,
        Err(RouterError::ProxyPassUriInNamedLocation { .. })
    ));

    // Case 12: `location /api/` with `rewrite ^/api/(.*) /$1 break;` + `proxy_pass http://up/ignored/;`
    // + `GET /api/foo` -> `/foo`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/ignored/",
        "/api/foo",
        &[],
        &[],
        Some("/foo"),
    )?;
    assert_eq!(uri, "/foo");

    // Case 13: `location /api/` + `proxy_pass http://$backend;` + `GET /api/v1/users?a=1` -> `/api/v1/users?a=1`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://$backend",
        "/api/v1/users?a=1",
        &[("backend", "pool_a")],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("pool_a", "/api/v1/users?a=1", true)
    );

    // Case 14: `location /api/` + `proxy_pass http://$backend/fixed;` + `GET /api/v1/users?a=1` -> `/fixed`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://$backend/fixed",
        "/api/v1/users?a=1",
        &[("backend", "pool_a")],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("pool_a", "/fixed", true)
    );

    // Case 15: `location ~ ^/v1/(.*)$` + `proxy_pass http://$backend/$1$is_args$args;` + `GET /v1/orders?id=9` -> `/orders?id=9`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::RegexCaseSensitive,
        r"^/v1/(.*)$",
        "http://$backend/$1$is_args$args",
        "/v1/orders?id=9",
        &[("backend", "orders_svc")],
        &["orders"],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("orders_svc", "/orders?id=9", true)
    );

    // Case 16: `location /dyn/` + `proxy_pass http://$host_var;` + `GET /dyn/ping` -> dynamic host flagged
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/dyn/",
        "http://$host_var",
        "/dyn/ping",
        &[("host_var", "10.20.30.40:9000")],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("10.20.30.40:9000", "/dyn/ping", true)
    );

    // Bonus: gRPC scheme parsing
    let grpc = ProxyPassRewriter::compile("grpcs://grpc_cluster", LocationModifier::Prefix, "/")?;
    match grpc {
        nginora_router::CompiledProxyPass::Static { scheme, .. } => {
            assert_eq!(scheme, ProxyScheme::Grpcs);
            assert!(scheme.is_tls());
        }
        nginora_router::CompiledProxyPass::Dynamic { .. } => {
            return Err("expected static grpc_pass".into());
        }
    }

    Ok(())
}

// ============================================================================
// 4. `HeaderTemplate::Static` vs `Dynamic` + `add_header` Inheritance
// ============================================================================

#[test]
fn header_template_static_vs_dynamic_and_inheritance() -> TestResult {
    let parent = vec![
        HeaderDirective {
            name: "X-Content-Type-Options".to_owned(),
            value: "nosniff".to_owned(),
            always: true,
            inherit: false,
        },
        HeaderDirective {
            name: "X-Frame-Options".to_owned(),
            value: "DENY".to_owned(),
            always: true,
            inherit: false,
        },
    ];

    // Standard Nginx child without `inherit` replaces parent completely.
    let child_replace = vec![HeaderDirective {
        name: "X-Cache-Status".to_owned(),
        value: "$upstream_cache_status".to_owned(),
        always: true,
        inherit: false,
    }];
    let eff_replace = resolve_inherited_headers(&parent, &child_replace);
    assert_eq!(eff_replace.len(), 1);

    // Nginora `inherit` merges parent + child.
    let child_inherit = vec![HeaderDirective {
        name: "X-Cache-Status".to_owned(),
        value: "$upstream_cache_status".to_owned(),
        always: true,
        inherit: true,
    }];
    let eff_inherit = resolve_inherited_headers(&parent, &child_inherit);
    assert_eq!(eff_inherit.len(), 3);

    let compiled = compile_header_templates(&eff_inherit)?;
    let static_hdr = compiled.first().ok_or("missing hdr 0")?;
    let dynamic_hdr = compiled.get(2).ok_or("missing hdr 2")?;

    assert!(static_hdr.is_static());
    assert!(matches!(static_hdr, HeaderTemplate::Static { .. }));
    assert!(!dynamic_hdr.is_static());
    assert!(matches!(dynamic_hdr, HeaderTemplate::Dynamic { .. }));

    let tables = VarTables::default();
    let ctx = RequestVarContext {
        upstream_cache_status: "HIT",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);
    let mut scratch = BytesMut::with_capacity(64);

    let ResolvedHeaderValue::Value(v_static) =
        static_hdr.resolve_value(&mut scratch, |var, out| engine.resolve_into(var, out))
    else {
        return Err("expected static header value".into());
    };
    assert_eq!(v_static.to_str()?, "nosniff");

    let ResolvedHeaderValue::Value(v_dyn) =
        dynamic_hdr.resolve_value(&mut scratch, |var, out| engine.resolve_into(var, out))
    else {
        return Err("expected dynamic header value".into());
    };
    assert_eq!(v_dyn.to_str()?, "HIT");

    Ok(())
}

// ============================================================================
// 5. Lazy Memoized `VarEngine`: Built-ins, `map`, `geo`, `split_clients`
// ============================================================================

#[test]
fn var_engine_lazy_memoized_map_geo_split_clients_and_builtins() -> TestResult {
    let maps = vec![
        MapConfig {
            source: "$http_upgrade".to_owned(),
            target: "connection_upgrade".to_owned(),
            default_value: Some("upgrade".to_owned()),
            hostnames: false,
            entries: vec![("".to_owned(), "close".to_owned())],
        },
        MapConfig {
            source: "$host".to_owned(),
            target: "env_tier".to_owned(),
            default_value: Some("prod".to_owned()),
            hostnames: true,
            entries: vec![
                ("*.staging.example.com".to_owned(), "staging".to_owned()),
                ("~^dev-([a-z]+)\\.".to_owned(), "dev-$1".to_owned()),
            ],
        },
    ];

    let geos = vec![GeoConfig {
        source: None,
        target: "net_zone".to_owned(),
        default_value: Some("public".to_owned()),
        entries: vec![
            ("10.0.0.0/8".to_owned(), "corp".to_owned()),
            ("10.1.2.0/24".to_owned(), "corp-admin".to_owned()),
            ("2001:db8::/32".to_owned(), "v6-lab".to_owned()),
        ],
    }];

    let splits = vec![SplitClientsConfig {
        key: "${remote_addr}AAA".to_owned(),
        target: "canary_bucket".to_owned(),
        buckets: vec![
            (Some(20.0), "canary".to_owned()),
            (None, "stable".to_owned()),
        ],
    }];

    let tables = VarTables::compile(&maps, &geos, &splits)?;
    let req_headers = vec![
        ("upgrade".to_owned(), "websocket".to_owned()),
        ("x-custom-id".to_owned(), "req-77".to_owned()),
        ("x-forwarded-for".to_owned(), "203.0.113.5".to_owned()),
        ("cookie".to_owned(), "theme=dark; session=abc123".to_owned()),
    ];
    let ctx = RequestVarContext {
        method: "GET",
        scheme: "https",
        host: "dev-alpha.example.com",
        http_host: "dev-alpha.example.com:443",
        uri: "/v1/items",
        request_uri: "/v1/items?page=3&sort=desc",
        args: "page=3&sort=desc",
        server_protocol: "HTTP/2.0",
        remote_addr: "10.1.2.55",
        request_headers: &req_headers,
        ..RequestVarContext::default()
    };

    let mut bag = LazyVarBag::new();
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);

    // Unused lazy tables MUST NOT be evaluated eagerly!
    assert_eq!(engine.bag().lazy_eval_count(), 0);

    // Built-ins & dynamic lookups
    assert_eq!(engine.get("$request_uri"), "/v1/items?page=3&sort=desc");
    assert_eq!(engine.get("$uri"), "/v1/items");
    assert_eq!(engine.get("$args"), "page=3&sort=desc");
    assert_eq!(engine.get("$is_args"), "?");
    assert_eq!(engine.get("$host"), "dev-alpha.example.com");
    assert_eq!(engine.get("$arg_page"), "3");
    assert_eq!(engine.get("$arg_sort"), "desc");
    assert_eq!(engine.get("$http_x_custom_id"), "req-77");
    assert_eq!(engine.get("$cookie_session"), "abc123");
    assert_eq!(
        engine.get("$proxy_add_x_forwarded_for"),
        "203.0.113.5, 10.1.2.55"
    );
    assert_eq!(engine.bag().lazy_eval_count(), 0);

    // First read of `map $connection_upgrade` evaluates lazily ONCE and memoizes.
    assert_eq!(engine.get("$connection_upgrade"), "upgrade");
    assert_eq!(engine.bag().lazy_eval_count(), 1);
    assert_eq!(engine.get("$connection_upgrade"), "upgrade");
    assert_eq!(engine.bag().lazy_eval_count(), 1);

    // Regex map with capture `$1`
    assert_eq!(engine.get("$env_tier"), "dev-alpha");
    assert_eq!(engine.bag().lazy_eval_count(), 2);

    // `geo` longest-prefix CIDR match (`10.1.2.0/24` beats `10.0.0.0/8`)
    assert_eq!(engine.get("$net_zone"), "corp-admin");
    assert_eq!(engine.bag().lazy_eval_count(), 3);
    assert_eq!(engine.get("$net_zone"), "corp-admin");
    assert_eq!(engine.bag().lazy_eval_count(), 3);

    // `split_clients` deterministic bucketing
    let bucket1 = engine.get("$canary_bucket");
    assert!(bucket1 == "canary" || bucket1 == "stable");
    assert_eq!(engine.bag().lazy_eval_count(), 4);
    assert_eq!(engine.get("$canary_bucket"), bucket1);
    assert_eq!(engine.bag().lazy_eval_count(), 4);

    // Verify statistical distribution of `split_clients` across 1,000 keys (~20% canary)
    let mut canary_count = 0usize;
    for i in 0..1000u32 {
        let ip = format!("192.0.2.{}", i % 256);
        let key_ip = format!("{ip}-{i}");
        let c = RequestVarContext {
            remote_addr: &key_ip,
            ..RequestVarContext::default()
        };
        let mut b = LazyVarBag::new();
        let mut e = VarEngine::new(&tables, &c, &mut b);
        if e.get("$canary_bucket") == "canary" {
            canary_count += 1;
        }
    }
    assert!(
        (140..=260).contains(&canary_count),
        "expected ~200 canary hits out of 1000, got {canary_count}"
    );

    // Escaped `\$` in template string stays literal
    let escaped = TemplateString::compile(r"cost=\$100 for $host");
    assert_eq!(
        engine.render_string(&escaped),
        "cost=$100 for dev-alpha.example.com"
    );

    Ok(())
}

// ============================================================================
// 6. `rewrite`, `return`, Safe `if`, Loop Guard, and `HttpRouter::explain_route`
// ============================================================================

#[test]
fn http_router_rewrite_return_safe_if_and_explain_route() -> TestResult {
    let mut http = HttpConfig::default();
    http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:80".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["shop.example.com".to_owned()],
        locations: vec![
            // Rewrite `last` -> internal redirect to `/v2/...`
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/old/".to_owned(),
                rewrites: vec![RewriteRule {
                    pattern: r"^/old/(.*)$".to_owned(),
                    replacement: "/v2/$1".to_owned(),
                    flag: RewriteFlag::Last,
                }],
                ..LocationConfig::default()
            },
            // Target of internal redirect with safe `if` + `proxy_pass`
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/v2/".to_owned(),
                if_blocks: vec![IfBlockConfig {
                    condition: IfCondition::Equals {
                        var: "$arg_block".to_owned(),
                        value: "1".to_owned(),
                    },
                    return_directive: Some(ReturnDirective {
                        status: 403,
                        body_or_url: Some("blocked".to_owned()),
                    }),
                    rewrites: Vec::new(),
                    set_vars: Vec::new(),
                    add_headers: Vec::new(),
                    proxy_set_headers: Vec::new(),
                    waf_mode: Some(WafMode::Block),
                }],
                proxy_pass: Some("http://shop_up/".to_owned()),
                ..LocationConfig::default()
            },
            // Infinite rewrite loop location -> must stop at 10 hops with 500
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/loop".to_owned(),
                rewrites: vec![RewriteRule {
                    pattern: r"^/loop(.*)$".to_owned(),
                    replacement: "/loop$1".to_owned(),
                    flag: RewriteFlag::Last,
                }],
                ..LocationConfig::default()
            },
            // Permanent redirect
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/moved".to_owned(),
                return_directive: Some(ReturnDirective {
                    status: 301,
                    body_or_url: Some("https://$host/new-home".to_owned()),
                }),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let router = HttpRouter::compile(&http)?;

    // 1. `rewrite ... last` -> matches `/v2/` -> `proxy_pass http://shop_up/` strips `/v2/`?
    // Wait: Case 12 applies when `rewrite ... break` ran inside the location; for `rewrite ... last`,
    // the new location `/v2/` did NOT run `rewrite ... break`, so `/v2/cart?k=1` -> `/cart?k=1`!
    let ex1 = router.explain_route("0.0.0.0:80", "shop.example.com", "/old/cart?k=1", "GET")?;
    assert_eq!(ex1.internal_redirects, 1);
    assert_eq!(ex1.matched_location_pattern.as_deref(), Some("/v2/"));
    assert_eq!(ex1.upstream_authority.as_deref(), Some("shop_up"));
    assert_eq!(ex1.upstream_uri.as_deref(), Some("/cart?k=1"));

    // 2. Safe `if` short-circuit with 403 when `?block=1`
    let ex2 = router.explain_route("0.0.0.0:80", "shop.example.com", "/v2/cart?block=1", "GET")?;
    assert_eq!(ex2.short_circuit_status, Some(403));

    // 3. `return 301 https://$host/new-home;`
    let ex3 = router.explain_route("0.0.0.0:80", "shop.example.com", "/moved", "GET")?;
    assert_eq!(ex3.short_circuit_status, Some(301));
    assert_eq!(
        ex3.redirect_location.as_deref(),
        Some("https://shop.example.com/new-home")
    );

    // 4. Infinite rewrite loop stops cleanly at 10 internal redirects -> 500
    let ex4 = router.explain_route("0.0.0.0:80", "shop.example.com", "/loop/x", "GET")?;
    assert_eq!(ex4.internal_redirects, 10);
    assert_eq!(ex4.short_circuit_status, Some(500));

    Ok(())
}

// ============================================================================
// 7. URI Normalization & Security Tests + Property Tests
// ============================================================================

#[test]
fn uri_normalization_and_traversal_defense() -> TestResult {
    assert_eq!(normalize_path("/api/v1/users", true)?, "/api/v1/users");
    assert_eq!(normalize_path("/api//v1///users", true)?, "/api/v1/users");
    assert_eq!(normalize_path("/api//v1", false)?, "/api//v1");
    assert_eq!(
        normalize_path("/api/./v1/../v2/items", true)?,
        "/api/v2/items"
    );
    assert_eq!(normalize_path("/api/a%2Fb/c", true)?, "/api/a/b/c");
    assert_eq!(normalize_path("/a/b/..", true)?, "/a/");

    assert_eq!(
        normalize_path("/../../etc/passwd", true),
        Err(UriNormalizeError::PathTraversal)
    );
    assert_eq!(
        normalize_path("/%2e%2e/%2e%2e/etc/passwd", true),
        Err(UriNormalizeError::PathTraversal)
    );
    assert_eq!(
        normalize_path("/api/%00admin", true),
        Err(UriNormalizeError::EmbeddedNul)
    );
    assert_eq!(
        normalize_path("/api/%ZZ", true),
        Err(UriNormalizeError::InvalidPercentEncoding)
    );
    assert_eq!(
        normalize_path("/api/%2", true),
        Err(UriNormalizeError::InvalidPercentEncoding)
    );
    assert_eq!(
        normalize_path("relative/path", true),
        Err(UriNormalizeError::InvalidStart)
    );
    Ok(())
}

proptest! {
    #[test]
    fn prop_normalize_path_never_panics_and_output_starts_with_slash_or_star(s in ".*") {
        if let Ok(norm) = normalize_path(&s, true) {
            prop_assert!(norm == "*" || norm.starts_with('/'));
            prop_assert!(!norm.contains('\0'));
            prop_assert!(!norm.contains("//"));
            prop_assert!(!norm.contains("/../"));
            prop_assert!(!norm.ends_with("/.."));
        }
    }

    #[test]
    fn prop_prefix_trie_matches_longest_prefix_linear_oracle(
        prefixes in prop::collection::vec("/[a-z/]{0,12}", 1..15),
        uri in "/[a-z/]{0,16}"
    ) {
        let mut unique = Vec::new();
        for p in prefixes {
            if !unique.contains(&p) {
                unique.push(p);
            }
        }
        let locs: Vec<LocationConfig> = unique
            .iter()
            .map(|p| loc(LocationModifier::Prefix, p))
            .collect();
        if let Ok(router) = LocationRouter::compile(&locs) {
            let expected = unique
                .iter()
                .enumerate()
                .filter(|(_, p)| uri.starts_with(p.as_str()))
                .max_by_key(|(_, p)| p.len())
                .map(|(i, _)| LocationId(i as u32));
            let actual = router.match_location(&uri).map(|m| m.location_id);
            prop_assert_eq!(actual, expected);
        }
    }
}

// ============================================================================
// 8. Wave-2 Whitebox Security Remediation Regression Suites
//    (`NGN-SEC-011`, `024`, `025`, `046`, `047`, `049`, `056`, `057`)
// ============================================================================

#[test]
fn sec_011_dynamic_proxy_pass_encodes_variables_and_rejects_invalid_uri() -> TestResult {
    // Case 15 with static `?fixed=1` and malicious `$1` containing spaces, `?`, `#`, CR/LF, and UTF-8.
    let compiled = ProxyPassRewriter::compile(
        "http://up/v1/$1?fixed=1&q=$arg_q",
        LocationModifier::RegexCaseSensitive,
        r"^/api/(.*)$",
    )?;
    let tables = VarTables::default();
    let ctx = RequestVarContext {
        method: "GET",
        scheme: "http",
        host: "example.com",
        uri: "/api/a b?evil=1#frag\r\nX-Bad: 1/café",
        request_uri: "/api/a%20b%3Fevil=1%23frag%0D%0AX-Bad:%201/caf%C3%A9?q=x%26y",
        args: "q=x&injected=1",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    bag.set_captures(smallvec::smallvec![
        "a b?evil=1#frag\r\nX-Bad: 1/café".into()
    ]);
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);

    let resolved = ProxyPassRewriter::rewrite(&compiled, ctx.request_uri, &mut engine, false)?;
    let uri_str = std::str::from_utf8(&resolved.upstream_uri)?;

    // Resulting URI MUST be valid `http::Uri` with no raw spaces/CR/LF/UTF-8 and `?`/`#` encoded in path.
    assert!(http::Uri::try_from(resolved.upstream_uri.as_ref()).is_ok());
    assert!(
        uri_str.starts_with("/v1/a%20b%3Fevil=1%23frag%0D%0AX-Bad:%201/caf%C3%A9?fixed=1&q=x"),
        "unexpected encoded dynamic URI: {uri_str}"
    );
    // Static `?` must be the ONLY `?` delimiter in the emitted URI.
    assert_eq!(uri_str.matches('?').count(), 1);
    assert!(!uri_str.contains('#'));
    assert!(!uri_str.contains('\r'));
    assert!(!uri_str.contains('\n'));

    // Explicitly returns `Err(InvalidUpstreamUri)` when static `proxy_pass` has raw CR/LF request_uri.
    let static_pp = ProxyPassRewriter::compile("http://up", LocationModifier::Prefix, "/api/")?;
    let err = ProxyPassRewriter::rewrite(&static_pp, "/api/bad\r\nuri", &mut engine, false);
    assert!(matches!(err, Err(RouterError::InvalidUpstreamUri { .. })));

    Ok(())
}

#[test]
fn sec_024_post_rewrite_path_normalization_prevents_acl_bypass_and_traversal() -> TestResult {
    let mut http = HttpConfig::default();
    http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:80".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["app.example.com".to_owned()],
        locations: vec![
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/entry".to_owned(),
                rewrites: vec![RewriteRule {
                    pattern: "^/entry$".to_owned(),
                    replacement: "/public/../admin".to_owned(),
                    flag: RewriteFlag::Last,
                }],
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/public/".to_owned(),
                return_directive: Some(ReturnDirective {
                    status: 200,
                    body_or_url: Some("public".to_owned()),
                }),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/admin".to_owned(),
                return_directive: Some(ReturnDirective {
                    status: 403,
                    body_or_url: Some("admin-denied".to_owned()),
                }),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/escape".to_owned(),
                rewrites: vec![RewriteRule {
                    pattern: "^/escape$".to_owned(),
                    replacement: "/a/../../etc/passwd".to_owned(),
                    flag: RewriteFlag::Last,
                }],
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let router = HttpRouter::compile(&http)?;

    // `rewrite ^/entry$ /public/../admin last;` MUST normalize to `/admin` and hit `/admin` 403 ACL!
    let ex_admin = router.explain_route("0.0.0.0:80", "app.example.com", "/entry", "GET")?;
    assert_eq!(ex_admin.normalized_uri, "/admin");
    assert_eq!(ex_admin.matched_location_pattern.as_deref(), Some("/admin"));
    assert_eq!(ex_admin.short_circuit_status, Some(403));

    // Traversal above root after rewrite MUST fail with 400!
    let ex_escape = router.explain_route("0.0.0.0:80", "app.example.com", "/escape", "GET")?;
    assert_eq!(ex_escape.short_circuit_status, Some(400));

    // Direct `CompiledRewriteRule::evaluate` returns `RewriteOutcome::InvalidUri` on missing `/` or NUL.
    let tables = VarTables::default();
    let ctx = RequestVarContext {
        uri: "/x",
        args: "t=relative/no-slash",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut eng = VarEngine::new(&tables, &ctx, &mut bag);

    let rule_rel = CompiledRewriteRule::compile(&RewriteRule {
        pattern: "^/x$".to_owned(),
        replacement: "$arg_t".to_owned(),
        flag: RewriteFlag::Break,
    })?;
    assert_eq!(
        rule_rel.evaluate(&mut eng),
        Some(RewriteOutcome::InvalidUri(UriNormalizeError::InvalidStart))
    );

    let rule_nul = CompiledRewriteRule::compile(&RewriteRule {
        pattern: "^/x$".to_owned(),
        replacement: "/bad%00path".to_owned(),
        flag: RewriteFlag::Break,
    })?;
    assert_eq!(
        rule_nul.evaluate(&mut eng),
        Some(RewriteOutcome::InvalidUri(UriNormalizeError::EmbeddedNul))
    );

    Ok(())
}

#[test]
fn sec_025_geo_canonicalizes_ipv4_mapped_ipv6_in_lookup_and_cidr() -> TestResult {
    let geos = vec![GeoConfig {
        source: None,
        target: "geo_zone".to_owned(),
        default_value: Some("public".to_owned()),
        entries: vec![
            ("10.0.0.0/8".to_owned(), "internal-v4".to_owned()),
            (
                "::ffff:192.168.1.0/120".to_owned(),
                "mapped-cidr".to_owned(),
            ),
            ("::ffff:172.16.5.9".to_owned(), "mapped-single".to_owned()),
            ("2001:db8::/32".to_owned(), "real-v6".to_owned()),
        ],
    }];
    let tables = VarTables::compile(&[], &geos, &[])?;

    // IPv4-mapped IPv6 client matches IPv4 `10.0.0.0/8` rule.
    for (ip, expected) in [
        ("::ffff:10.0.0.5", "internal-v4"),
        ("10.0.0.5", "internal-v4"),
        ("192.168.1.42", "mapped-cidr"),
        ("::ffff:192.168.1.42", "mapped-cidr"),
        ("172.16.5.9", "mapped-single"),
        ("::ffff:172.16.5.9", "mapped-single"),
        ("2001:db8::1", "real-v6"),
        ("203.0.113.9", "public"),
    ] {
        let ctx = RequestVarContext {
            remote_addr: ip,
            ..RequestVarContext::default()
        };
        let mut bag = LazyVarBag::new();
        let mut eng = VarEngine::new(&tables, &ctx, &mut bag);
        assert_eq!(eng.get("$geo_zone"), expected, "mismatch for IP {ip}");
    }

    Ok(())
}

#[test]
fn sec_046_merge_slashes_off_preserves_trailing_slash_and_handles_empty_segments() -> TestResult {
    assert_eq!(normalize_path("/a/b/..", false)?, "/a/");
    assert_eq!(normalize_path("/a/b/.", false)?, "/a/b/");
    assert_eq!(normalize_path("/a//..", false)?, "/");
    assert_eq!(normalize_path("/a//b", false)?, "/a//b");
    assert_eq!(normalize_path("/a//b/", false)?, "/a//b/");
    assert_eq!(normalize_path("/a//", false)?, "/a//");
    assert_eq!(normalize_path("//", false)?, "//");
    assert_eq!(
        normalize_path("//..", false),
        Err(UriNormalizeError::PathTraversal)
    );
    Ok(())
}

#[test]
fn sec_047_duplicate_headers_join_and_binary_remote_addr_is_lossless() -> TestResult {
    // 1. Duplicate request headers join with ", " in `$http_*` and `$proxy_add_x_forwarded_for`.
    let headers = vec![
        ("x-role".to_owned(), "user".to_owned()),
        ("x-role".to_owned(), "admin".to_owned()),
        ("x-forwarded-for".to_owned(), "198.51.100.1".to_owned()),
        ("x-forwarded-for".to_owned(), "198.51.100.2".to_owned()),
        ("cookie".to_owned(), "a=1".to_owned()),
        ("cookie".to_owned(), "sid=xyz".to_owned()),
    ];
    let ctx = RequestVarContext {
        remote_addr: "192.168.1.1",
        request_headers: &headers,
        ..RequestVarContext::default()
    };
    assert_eq!(
        ctx.get_request_header("x-role").as_deref(),
        Some("user, admin")
    );
    assert_eq!(ctx.get_cookie("sid"), Some("xyz"));

    let tables_empty = VarTables::default();
    let mut bag = LazyVarBag::new();
    let mut eng = VarEngine::new(&tables_empty, &ctx, &mut bag);
    assert_eq!(eng.get("$http_x_role"), "user, admin");
    assert_eq!(
        eng.get("$proxy_add_x_forwarded_for"),
        "198.51.100.1, 198.51.100.2, 192.168.1.1"
    );

    // 2. `$binary_remote_addr` raw octets >= 0x80 remain distinct in `map` and `get_bytes`!
    let bin1 = eng.get_bytes("$binary_remote_addr");
    assert_eq!(bin1.as_ref(), &[192, 168, 1, 1]);

    // Two IPs whose first two octets are both >= 0x80 (would collide as U+FFFD under lossy UTF-8!).
    // Use `map` regex on raw bytes (`(?-u)` matches raw non-UTF-8 bytes in `regex::bytes`).
    let maps = vec![MapConfig {
        source: "$binary_remote_addr".to_owned(),
        target: "ip_class".to_owned(),
        default_value: Some("other".to_owned()),
        hostnames: false,
        entries: vec![
            (
                r"~(?-u)^\xC0\xA8\x01\x01$".to_owned(),
                "ip-192-168-1-1".to_owned(),
            ),
            (
                r"~(?-u)^\xC1\xA9\x01\x01$".to_owned(),
                "ip-193-169-1-1".to_owned(),
            ),
        ],
    }];
    let tables = VarTables::compile(&maps, &[], &[])?;

    let ctx_a = RequestVarContext {
        remote_addr: "192.168.1.1",
        ..RequestVarContext::default()
    };
    let mut bag_a = LazyVarBag::new();
    let mut eng_a = VarEngine::new(&tables, &ctx_a, &mut bag_a);
    assert_eq!(eng_a.get("$ip_class"), "ip-192-168-1-1");

    let ctx_b = RequestVarContext {
        remote_addr: "193.169.1.1",
        ..RequestVarContext::default()
    };
    let mut bag_b = LazyVarBag::new();
    let mut eng_b = VarEngine::new(&tables, &ctx_b, &mut bag_b);
    assert_eq!(eng_b.get("$ip_class"), "ip-193-169-1-1");

    Ok(())
}

#[test]
fn sec_049_open_redirect_backslash_double_slash_host_validation_and_braced_scheme() -> TestResult {
    // 1. `/%5cevil.com` decoded to `/\evil.com` in `$uri` MUST encode `\` as `%5C` in `Location`.
    let tables = VarTables::default();
    let norm = normalize_request_uri("/%5cevil.com", true)?;
    assert_eq!(norm.uri, r"/\evil.com");
    let ctx = RequestVarContext {
        scheme: "https",
        host: "good.example.com",
        uri: &norm.uri,
        request_uri: "/%5cevil.com",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut eng = VarEngine::new(&tables, &ctx, &mut bag);

    let ret = CompiledReturn::compile(&ReturnDirective {
        status: 302,
        body_or_url: Some("$uri".to_owned()),
    });
    let action = ret.evaluate(&mut eng);
    assert_eq!(action.location.as_deref(), Some("/%5Cevil.com"));

    // Leading `//` on relative redirect collapses to single `/`.
    assert_eq!(
        sanitize_redirect_location("//evil.com/path"),
        "/evil.com/path"
    );
    assert_eq!(
        sanitize_redirect_location("///evil.com\\x"),
        "/evil.com%5Cx"
    );

    // 2. `${scheme}://...` triggers `auto_redirect` (`302`).
    let rule_braced = CompiledRewriteRule::compile(&RewriteRule {
        pattern: "^/(.*)$".to_owned(),
        replacement: "${scheme}://canonical.example.com/$1".to_owned(),
        flag: RewriteFlag::None,
    })?;
    let ctx2 = RequestVarContext {
        scheme: "https",
        uri: "/home",
        ..RequestVarContext::default()
    };
    let mut bag2 = LazyVarBag::new();
    let mut eng2 = VarEngine::new(&tables, &ctx2, &mut bag2);
    let outcome = rule_braced.evaluate(&mut eng2);
    assert!(matches!(
        outcome,
        Some(RewriteOutcome::Return(ref a))
            if a.status == 302 && a.location.as_deref() == Some("https://canonical.example.com/home")
    ));

    // 3. RFC 9110 `Host` validation rejects `@`, `/`, `?`, `#`, `\`, spaces, CTLs, bad ports.
    assert!(is_valid_host("api.example.com:8443"));
    assert!(is_valid_host("[::1]:8080"));
    assert!(is_valid_host("example.com."));
    assert_eq!(
        validate_and_normalize_host("API.Example.COM:443")?,
        "api.example.com"
    );

    for bad_host in [
        "evil.com@good.example.com",
        "evil.com/path",
        "evil.com?q=1",
        "evil.com#frag",
        "evil.com\\path",
        "evil.com:99999",
        "evil.com:abc",
        "bad host",
        "evil.com\r\nX-Injected: 1",
        "[::1",
    ] {
        assert!(
            !is_valid_host(bad_host),
            "expected invalid host: {bad_host}"
        );
        assert!(matches!(
            validate_and_normalize_host(bad_host),
            Err(RouterError::InvalidHost { .. })
        ));
    }

    Ok(())
}

#[test]
fn sec_056_header_template_distinguishes_empty_from_invalid_bytes_and_no_crlf_in_return()
-> TestResult {
    let tpl = HeaderTemplate::compile(&HeaderDirective {
        name: "X-Custom".to_owned(),
        value: "$uri".to_owned(),
        always: true,
        inherit: false,
    })?;

    let tables = VarTables::default();
    let mut scratch = BytesMut::with_capacity(64);

    // 1. Empty evaluates to `ResolvedHeaderValue::Empty`.
    let ctx_empty = RequestVarContext {
        uri: "",
        ..RequestVarContext::default()
    };
    let mut bag_empty = LazyVarBag::new();
    let mut eng_empty = VarEngine::new(&tables, &ctx_empty, &mut bag_empty);
    assert_eq!(
        tpl.resolve_value(&mut scratch, |var, out| eng_empty.resolve_into(var, out)),
        ResolvedHeaderValue::Empty
    );

    // 2. CR/LF control bytes evaluate to `ResolvedHeaderValue::InvalidBytes` (NOT `Empty`!).
    let ctx_crlf = RequestVarContext {
        uri: "/ok\r\nSet-Cookie: evil=1",
        ..RequestVarContext::default()
    };
    let mut bag_crlf = LazyVarBag::new();
    let mut eng_crlf = VarEngine::new(&tables, &ctx_crlf, &mut bag_crlf);
    assert_eq!(
        tpl.resolve_value(&mut scratch, |var, out| eng_crlf.resolve_into(var, out)),
        ResolvedHeaderValue::InvalidBytes
    );

    // 3. `CompiledReturn` never emits raw CR/LF in `Location`.
    let ret = CompiledReturn::compile(&ReturnDirective {
        status: 302,
        body_or_url: Some("https://example.com$uri".to_owned()),
    });
    let action = ret.evaluate(&mut eng_crlf);
    let loc_val = action.location.ok_or("expected location")?;
    assert!(!loc_val.contains('\r'));
    assert!(!loc_val.contains('\n'));
    assert!(loc_val.contains("%0D%0A"));

    Ok(())
}

#[test]
fn sec_057_bounded_var_expansion_no_memo_poisoning_and_duplicate_target_rejection() -> TestResult {
    // 1. Exponential DAG ("Billion Laughs") expansion stops cleanly at `MAX_VAR_RENDER_BYTES` (64 KiB).
    let base_chunk = "A".repeat(1024);
    let amp_maps = vec![
        MapConfig {
            source: "$uri".to_owned(),
            target: "v0".to_owned(),
            default_value: Some(base_chunk),
            hostnames: false,
            entries: Vec::new(),
        },
        MapConfig {
            source: "$uri".to_owned(),
            target: "v1".to_owned(),
            default_value: Some("$v0$v0$v0$v0$v0$v0$v0$v0".to_owned()),
            hostnames: false,
            entries: Vec::new(),
        },
        MapConfig {
            source: "$uri".to_owned(),
            target: "v2".to_owned(),
            default_value: Some("$v1$v1$v1$v1$v1$v1$v1$v1".to_owned()),
            hostnames: false,
            entries: Vec::new(),
        },
        MapConfig {
            source: "$uri".to_owned(),
            target: "v3".to_owned(),
            default_value: Some("$v2$v2$v2$v2$v2$v2$v2$v2".to_owned()),
            hostnames: false,
            entries: Vec::new(),
        },
    ];
    let amp_tables = VarTables::compile(&amp_maps, &[], &[])?;
    let ctx = RequestVarContext {
        uri: "/test",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut eng = VarEngine::new(&amp_tables, &ctx, &mut bag);
    let rendered = eng.get("$v3");
    assert_eq!(rendered.len(), MAX_VAR_RENDER_BYTES);

    // 2. Depth-8 truncation MUST NOT poison `bag.memo` for subsequent shallower lookups!
    // Chain: m0 -> m1 -> m2 -> m3 -> m4 -> m5 -> m6 -> m7 -> m8 ("leaf").
    let mut chain_maps = Vec::new();
    for i in 0..8usize {
        chain_maps.push(MapConfig {
            source: "$uri".to_owned(),
            target: format!("m{i}"),
            default_value: Some(format!("$m{}", i + 1)),
            hostnames: false,
            entries: Vec::new(),
        });
    }
    chain_maps.push(MapConfig {
        source: "$uri".to_owned(),
        target: "m8".to_owned(),
        default_value: Some("leaf".to_owned()),
        hostnames: false,
        entries: Vec::new(),
    });
    let chain_tables = VarTables::compile(&chain_maps, &[], &[])?;
    let mut chain_bag = LazyVarBag::new();
    let mut chain_eng = VarEngine::new(&chain_tables, &ctx, &mut chain_bag);

    // Reading `$m0` hits `MAX_VAR_EVAL_DEPTH` (8) at `$m8` -> returns `""` (truncated).
    assert_eq!(chain_eng.get("$m0"), "");
    // Subsequent lookup of `$m5` (depth 0..3 < 8) and `$m8` (depth 0) MUST return `"leaf"`, NOT poisoned `""`!
    assert_eq!(chain_eng.get("$m5"), "leaf");
    assert_eq!(chain_eng.get("$m8"), "leaf");

    // 3. Duplicate targets across `map`/`geo`/`split_clients` are rejected at compile time.
    let dup_err = VarTables::compile(
        &[MapConfig {
            source: "$uri".to_owned(),
            target: "dup_var".to_owned(),
            default_value: Some("a".to_owned()),
            hostnames: false,
            entries: Vec::new(),
        }],
        &[GeoConfig {
            source: None,
            target: "dup_var".to_owned(),
            default_value: Some("b".to_owned()),
            entries: Vec::new(),
        }],
        &[],
    );
    assert!(matches!(
        dup_err,
        Err(RouterError::DuplicateVariableTarget { ref target }) if target == "dup_var"
    ));

    Ok(())
}

#[test]
fn virtual_host_router_exact_and_family_wildcard_precedence() -> TestResult {
    let http = HttpConfig {
        servers: vec![
            ServerConfig {
                listens: vec![ListenConfig {
                    addr: "127.0.0.1:18089".to_owned(),
                    default_server: true,
                    ..ListenConfig::default()
                }],
                server_names: vec!["bench.local".to_owned()],
                ..ServerConfig::default()
            },
            ServerConfig {
                listens: vec![ListenConfig {
                    addr: "0.0.0.0:8444".to_owned(),
                    default_server: true,
                    ..ListenConfig::default()
                }],
                server_names: vec!["v4.example.test".to_owned()],
                ..ServerConfig::default()
            },
            ServerConfig {
                listens: vec![ListenConfig {
                    addr: "[::]:8444".to_owned(),
                    default_server: true,
                    ..ListenConfig::default()
                }],
                server_names: vec!["v6.example.test".to_owned()],
                ..ServerConfig::default()
            },
        ],
        ..HttpConfig::default()
    };

    let router = HttpRouter::compile(&http)?;

    let exact = router
        .virtual_host_router("127.0.0.1:18089")
        .ok_or("missing exact listener")?;
    assert_eq!(exact.match_host_fast("unknown.test").server_id, ServerId(0));

    let v4 = router
        .virtual_host_router("10.0.0.5:8444")
        .ok_or("missing ipv4 wildcard listener")?;
    assert_eq!(v4.match_host_fast("unknown.test").server_id, ServerId(1));

    let v6 = router
        .virtual_host_router("[2001:db8::1]:8444")
        .ok_or("missing ipv6 wildcard listener")?;
    assert_eq!(v6.match_host_fast("unknown.test").server_id, ServerId(2));

    assert!(router.virtual_host_router("10.0.0.5:9999").is_none());
    Ok(())
}

#[test]
fn ssl_ja3_ja4_variables_render_and_drive_map() -> TestResult {
    let maps = vec![MapConfig {
        source: "$ssl_ja4".to_owned(),
        target: "ja4_class".to_owned(),
        default_value: Some("unknown".to_owned()),
        hostnames: false,
        entries: vec![
            (
                "t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned(),
                "chrome".to_owned(),
            ),
            ("~^t13d.*_000000000000$".to_owned(), "odd".to_owned()),
        ],
    }];
    let tables = VarTables::compile(&maps, &[], &[])?;
    let ctx = RequestVarContext {
        ssl_ja3: "ada70206e40642a3e4461f35503241d5",
        ssl_ja3_string: "771,4865,0-10,29,0",
        ssl_ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
        ssl_ja4_r: "t13d1516h2_1301_000a",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);
    assert_eq!(engine.get("$ja4_class"), "chrome");
    let tpl = TemplateString::compile("$ssl_ja4|${ssl_ja3}|$ssl_ja3_string|$ssl_ja4_r");
    assert_eq!(
        engine.render_string(&tpl),
        "t13d1516h2_8daaf6152771_e5627efa2ab1|ada70206e40642a3e4461f35503241d5|771,4865,0-10,29,0|t13d1516h2_1301_000a"
    );

    // Plain HTTP / no fingerprint: variables are empty, map falls back to default.
    let empty = RequestVarContext::default();
    let mut bag2 = LazyVarBag::new();
    let mut engine2 = VarEngine::new(&tables, &empty, &mut bag2);
    assert_eq!(engine2.get("$ssl_ja4"), "");
    assert_eq!(engine2.get("$ja4_class"), "unknown");
    Ok(())
}

// ============================================================================
// 9. Wave 1 Router/Vars Enhancements
// ============================================================================

#[test]
fn new_var_ids_and_dynamic_prefix_lookups() -> TestResult {
    assert_eq!(VarId::from_name("msec"), Some(VarId::Msec));
    assert_eq!(VarId::from_name("https"), Some(VarId::Https));
    assert_eq!(
        VarId::from_name("geoip_country_name"),
        Some(VarId::GeoipCountryName)
    );
    assert_eq!(VarId::from_name("geoip_org"), Some(VarId::GeoipOrg));
    assert_eq!(
        VarId::from_name("ssl_preread_server_name"),
        Some(VarId::SslPrereadServerName)
    );
    assert_eq!(
        VarRef::parse("$jwt_claim_tenant_id"),
        VarRef::JwtClaim("tenant_id".into())
    );
    assert_eq!(
        VarRef::parse("$sent_http_content_type"),
        VarRef::SentHttpHeader("content-type".into())
    );
    assert_eq!(
        VarRef::parse("$upstream_http_x_cache"),
        VarRef::UpstreamHttpHeader("x-cache".into())
    );

    let tables = VarTables::default();
    let sent_headers = vec![
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("x-tag".to_owned(), "a".to_owned()),
        ("X-Tag".to_owned(), "b".to_owned()),
    ];
    let upstream_headers = vec![
        ("ETag".to_owned(), "\"v1\"".to_owned()),
        ("x-upstream-hop".to_owned(), "edge".to_owned()),
    ];
    let jwt_claims = vec![
        ("sub".to_owned(), "user-42".to_owned()),
        ("tenant_id".to_owned(), "acme".to_owned()),
    ];

    // 1. Live $msec formatting + TLS $https inference from scheme
    let tls_ctx = RequestVarContext {
        scheme: "https",
        geoip_country_name: "United States",
        geoip_org: "AS15169 Google LLC",
        ssl_preread_server_name: "preread.example.com",
        sent_headers: &sent_headers,
        upstream_headers: &upstream_headers,
        jwt_claims: &jwt_claims,
        ..RequestVarContext::default()
    };
    assert_eq!(tls_ctx.get_https(), "on");
    assert_eq!(tls_ctx.get_geoip_country_name(), "United States");
    assert_eq!(tls_ctx.get_geoip_org(), "AS15169 Google LLC");
    assert_eq!(tls_ctx.get_ssl_preread_server_name(), "preread.example.com");
    assert_eq!(tls_ctx.get_jwt_claim("sub"), Some("user-42"));
    assert_eq!(tls_ctx.get_jwt_claim("missing"), None);
    assert_eq!(
        tls_ctx.get_sent_header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        tls_ctx.get_upstream_header("etag").as_deref(),
        Some("\"v1\"")
    );

    let mut bag = LazyVarBag::new();
    bag.set_jwt_claim("role", "admin");
    let mut eng = VarEngine::new(&tables, &tls_ctx, &mut bag);

    let msec_live = eng.get("$msec");
    let (secs_part, millis_part) = msec_live
        .split_once('.')
        .ok_or("expected '.' in $msec output")?;
    let secs_num: u64 = secs_part.parse()?;
    assert!(secs_num > 1_700_000_000);
    assert_eq!(millis_part.len(), 3);
    assert!(millis_part.bytes().all(|b| b.is_ascii_digit()));

    assert_eq!(eng.get("$https"), "on");
    assert_eq!(eng.get("$geoip_country_name"), "United States");
    assert_eq!(eng.get("$geoip_org"), "AS15169 Google LLC");
    assert_eq!(eng.get("$ssl_preread_server_name"), "preread.example.com");
    assert_eq!(eng.get("$jwt_claim_sub"), "user-42");
    assert_eq!(eng.get("${jwt_claim_tenant_id}"), "acme");
    assert_eq!(
        eng.render_string(&TemplateString::compile("${jwt_claim_tenant_id}")),
        "acme"
    );
    assert_eq!(eng.get("$jwt_claim_role"), "admin");
    assert_eq!(eng.get("$jwt_claim_unknown"), "");
    assert_eq!(eng.get("$jwt_claim_"), "");
    assert_eq!(eng.get("$sent_http_content_type"), "application/json");
    assert_eq!(eng.get("$sent_http_x_tag"), "a, b");
    assert_eq!(eng.get("$upstream_http_etag"), "\"v1\"");
    assert_eq!(eng.get("$upstream_http_x_upstream_hop"), "edge");

    // 2. Plain HTTP $https == "" and explicit $msec override
    let plain_ctx = RequestVarContext {
        scheme: "http",
        msec: "1700000123.045",
        ..RequestVarContext::default()
    };
    assert_eq!(plain_ctx.get_https(), "");
    assert_eq!(plain_ctx.get_msec().as_ref(), "1700000123.045");
    let mut bag_plain = LazyVarBag::new();
    let mut eng_plain = VarEngine::new(&tables, &plain_ctx, &mut bag_plain);
    assert_eq!(eng_plain.get("$https"), "");
    assert_eq!(eng_plain.get("$msec"), "1700000123.045");

    Ok(())
}

#[test]
fn nested_regex_precedence_matches_nginx_core_find_location() -> TestResult {
    // Structure:
    // 0: /admin/ (prefix)
    //    1: /admin/sub/ (nested prefix, NO nested regex)
    //       2: ~ \.json$ (Wait: keep /admin/sub/ without nested regex, test 2-level separately!)
    //    2: ~ ^/admin/users/(\d+)$ (nested regex inside /admin/)
    //    3: ~ \.png$ (nested regex inside /admin/)
    // 4: /admin/public/ (sibling longer prefix without nested regex)
    // 5: ~ /users/ (server-level regex)
    // 6: ~ \.php$ (server-level regex)
    let mut admin = loc(LocationModifier::Prefix, "/admin/");
    admin.nested_locations = vec![
        loc(LocationModifier::Prefix, "/admin/sub/"), // 1
        loc(
            LocationModifier::RegexCaseSensitive,
            r"^/admin/users/(\d+)$",
        ), // 2
        loc(LocationModifier::RegexCaseSensitive, r"\.png$"), // 3
    ];

    let mut v1 = loc(LocationModifier::Prefix, "/v1/"); // 7
    let mut v1_items = loc(LocationModifier::Prefix, "/v1/items/"); // 8
    v1_items.nested_locations = vec![
        loc(LocationModifier::RegexCaseSensitive, r"\.json$"), // 9 (grandchild regex)
    ];
    v1.nested_locations = vec![
        v1_items,
        loc(LocationModifier::RegexCaseSensitive, r"\.json$"), // 10 (child regex)
    ];

    let locations = vec![
        admin,                                                 // 0 (children 1, 2, 3)
        loc(LocationModifier::Prefix, "/admin/public/"),       // 4
        loc(LocationModifier::RegexCaseSensitive, r"/users/"), // 5
        loc(LocationModifier::RegexCaseSensitive, r"\.php$"),  // 6
        v1,                                                    // 7 (children 8->9, 10)
        loc(LocationModifier::RegexCaseSensitive, r"\.json$"), // 11 (server regex)
    ];

    let router = LocationRouter::compile(&locations)?;

    // 1. Nested regex inside `/admin/` MUST beat server-level regex `~ /users/`.
    let m1 = router
        .match_location("/admin/users/42")
        .ok_or("expected nested regex")?;
    assert_eq!(m1.location_id, LocationId(2));
    assert_eq!(m1.tier, LocationMatchTier::Regex);
    assert_eq!(m1.captures.first().map(Box::as_ref), Some("42"));
    assert_eq!(
        router
            .match_location_fast("/admin/users/42")
            .map(|m| m.location_id),
        Some(LocationId(2))
    );

    // 2. `/admin/sub/index.php`: `/admin/`'s nested regexes don't match `.php`, so server-level
    //    regex `~ \.php$` MUST win over nested plain prefix `/admin/sub/`!
    let m2 = router
        .match_location("/admin/sub/index.php")
        .ok_or("expected server regex .php")?;
    assert_eq!(m2.location_id, LocationId(6));
    assert_eq!(m2.tier, LocationMatchTier::Regex);
    assert_eq!(
        router
            .match_location_fast("/admin/sub/index.php")
            .map(|m| m.location_id),
        Some(LocationId(6))
    );

    // 3. `/admin/sub/page.html`: no regex matches anywhere -> deepest prefix `/admin/sub/`.
    let m3 = router
        .match_location("/admin/sub/page.html")
        .ok_or("expected /admin/sub/ fallback")?;
    assert_eq!(m3.location_id, LocationId(1));
    assert_eq!(m3.tier, LocationMatchTier::Prefix);

    // 4. Sibling longer prefix `/admin/public/icon.png` has no nested regex, so `/admin/`'s
    //    nested regex `\.png$` is NOT evaluated; falls back to `/admin/public/`.
    let m4 = router
        .match_location("/admin/public/icon.png")
        .ok_or("expected /admin/public/ fallback")?;
    assert_eq!(m4.location_id, LocationId(4));
    assert_eq!(m4.tier, LocationMatchTier::Prefix);

    // 5. 2-level nested regex: `/v1/items/a.json` picks grandchild (9), while `/v1/other/a.json`
    //    picks `/v1/` child (10), both beating server-level `\.json$` (11).
    let m5 = router
        .match_location("/v1/items/a.json")
        .ok_or("expected grandchild regex")?;
    assert_eq!(m5.location_id, LocationId(9));
    let m6 = router
        .match_location("/v1/other/a.json")
        .ok_or("expected child regex")?;
    assert_eq!(m6.location_id, LocationId(10));

    Ok(())
}

#[test]
fn if_condition_rhs_interpolates_variables() -> TestResult {
    let tables = VarTables::default();
    let ctx = RequestVarContext {
        host: "api.example.com",
        args: "a=hello&b=hello&env=prod&token=prefix_prod",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    bag.set_var("expected_host", "api.example.com");
    let mut eng = VarEngine::new(&tables, &ctx, &mut bag);

    // 1. `if ($arg_a = $arg_b)` -> true when equal
    let eq_vars = CompiledIfCondition::compile(&IfCondition::Equals {
        var: "$arg_a".to_owned(),
        value: "$arg_b".to_owned(),
    })?;
    assert!(eq_vars.evaluate(&mut eng));

    // 2. `if ($arg_a = $arg_env)` -> false when unequal
    let neq_vars = CompiledIfCondition::compile(&IfCondition::Equals {
        var: "$arg_a".to_owned(),
        value: "$arg_env".to_owned(),
    })?;
    assert!(!neq_vars.evaluate(&mut eng));

    // 3. `if ($arg_token != "prefix_$arg_env")` -> false because both equal "prefix_prod"
    let neq_prefix = CompiledIfCondition::compile(&IfCondition::NotEquals {
        var: "$arg_token".to_owned(),
        value: "prefix_$arg_env".to_owned(),
    })?;
    assert!(!neq_prefix.evaluate(&mut eng));

    // 4. `if ($host = ${expected_host})` -> true
    let eq_braced = CompiledIfCondition::compile(&IfCondition::Equals {
        var: "$host".to_owned(),
        value: "${expected_host}".to_owned(),
    })?;
    assert!(eq_braced.evaluate(&mut eng));

    // 5. Escaped `\$b` stays literal `"$b"`
    let ctx_lit = RequestVarContext {
        args: "a=$b",
        ..RequestVarContext::default()
    };
    let mut bag_lit = LazyVarBag::new();
    let mut eng_lit = VarEngine::new(&tables, &ctx_lit, &mut bag_lit);
    let eq_escaped = CompiledIfCondition::compile(&IfCondition::Equals {
        var: "$arg_a".to_owned(),
        value: r"\$b".to_owned(),
    })?;
    assert!(eq_escaped.evaluate(&mut eng_lit));

    Ok(())
}

#[test]
fn explain_route_reports_grpc_pass_and_fastcgi_pass() -> TestResult {
    let mut http = HttpConfig::default();
    http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:80".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["svc.example.com".to_owned()],
        locations: vec![
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/grpc/".to_owned(),
                grpc_pass: Some("grpcs://grpc_backend:50051".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/grpc-bare/".to_owned(),
                grpc_pass: Some("grpc_pool".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::RegexCaseSensitive,
                pattern: r"\.php$".to_owned(),
                fastcgi: Some(FastCgiConfig {
                    pass: "unix:/run/php/php-fpm.sock".to_owned(),
                    ..FastCgiConfig::default()
                }),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let router = HttpRouter::compile(&http)?;

    let ex_grpc = router.explain_route(
        "0.0.0.0:80",
        "svc.example.com",
        "/grpc/pkg.Svc/Call",
        "POST",
    )?;
    assert_eq!(
        ex_grpc.upstream_authority.as_deref(),
        Some("grpc_backend:50051")
    );
    assert_eq!(ex_grpc.upstream_uri.as_deref(), Some("/grpc/pkg.Svc/Call"));
    assert!(
        ex_grpc
            .steps
            .iter()
            .any(|s| s.contains("grpc_pass -> grpcs://grpc_backend:50051/grpc/pkg.Svc/Call"))
    );

    let ex_grpc_bare =
        router.explain_route("0.0.0.0:80", "svc.example.com", "/grpc-bare/Ping", "POST")?;
    assert_eq!(
        ex_grpc_bare.upstream_authority.as_deref(),
        Some("grpc_pool")
    );
    assert_eq!(
        ex_grpc_bare.upstream_uri.as_deref(),
        Some("/grpc-bare/Ping")
    );
    assert!(
        ex_grpc_bare
            .steps
            .iter()
            .any(|s| s.contains("grpc_pass -> grpc://grpc_pool/grpc-bare/Ping"))
    );

    let ex_fcgi = router.explain_route("0.0.0.0:80", "svc.example.com", "/app/index.php", "GET")?;
    assert_eq!(
        ex_fcgi.upstream_authority.as_deref(),
        Some("unix:/run/php/php-fpm.sock")
    );
    assert_eq!(ex_fcgi.upstream_uri.as_deref(), Some("/app/index.php"));
    assert!(
        ex_fcgi
            .steps
            .iter()
            .any(|s| s.contains("fastcgi_pass -> unix:/run/php/php-fpm.sock"))
    );

    Ok(())
}

#[test]
fn invalid_referer_var_evaluates_correctly() {
    let tpl = TemplateString::compile("ref=$invalid_referer");
    let tables = VarTables::default();

    let ctx_valid = RequestVarContext::default();
    let mut bag_valid = LazyVarBag::new();
    let mut eng_valid = VarEngine::new(&tables, &ctx_valid, &mut bag_valid);
    assert_eq!(eng_valid.render_string(&tpl), "ref=");

    let ctx_invalid = RequestVarContext {
        invalid_referer: "1",
        ..RequestVarContext::default()
    };
    let mut bag_invalid = LazyVarBag::new();
    let mut eng_invalid = VarEngine::new(&tables, &ctx_invalid, &mut bag_invalid);
    assert_eq!(eng_invalid.render_string(&tpl), "ref=1");
}

proptest! {
    #[test]
    fn prop_fast_and_full_location_match_agree_with_nested_regexes(
        uri in "/(admin|api|static)/(users|items|sub)/[a-z0-9]{1,8}\\.(png|php|html)"
    ) {
        let mut admin = loc(LocationModifier::Prefix, "/admin/");
        admin.nested_locations = vec![
            loc(LocationModifier::Prefix, "/admin/sub/"),
            loc(LocationModifier::RegexCaseSensitive, r"^/admin/users/"),
            loc(LocationModifier::RegexCaseSensitive, r"\.png$"),
        ];
        let locations = vec![
            admin,
            loc(LocationModifier::PreferentialPrefix, "/static/"),
            loc(LocationModifier::RegexCaseSensitive, r"\.php$"),
            loc(LocationModifier::Prefix, "/"),
        ];
        if let Ok(router) = LocationRouter::compile(&locations) {
            let fast = router.match_location_fast(&uri);
            let full = router.match_location(&uri);
            prop_assert_eq!(
                fast.map(|m| (m.location_id, m.tier)),
                full.map(|m| (m.location_id, m.tier))
            );
        }
    }

    #[test]
    fn prop_dynamic_prefix_vars_lookup_never_panics(
        key in "[a-z][a-z0-9_]{0,12}",
        val in "[a-zA-Z0-9_-]{1,16}"
    ) {
        let header_name = key.replace('_', "-");
        let sent = vec![(header_name.clone(), val.clone())];
        let upstream = vec![(header_name, val.clone())];
        let claims = vec![(key.clone(), val.clone())];
        let ctx = RequestVarContext {
            sent_headers: &sent,
            upstream_headers: &upstream,
            jwt_claims: &claims,
            ..RequestVarContext::default()
        };
        let tables = VarTables::default();
        let mut bag = LazyVarBag::new();
        let mut eng = VarEngine::new(&tables, &ctx, &mut bag);

        prop_assert_eq!(eng.get(&format!("$jwt_claim_{key}")), val.clone());
        prop_assert_eq!(eng.get(&format!("$sent_http_{key}")), val.clone());
        prop_assert_eq!(eng.get(&format!("$upstream_http_{key}")), val);
    }
}

#[test]
fn audit_041_proxy_pass_rejects_malformed_authority_and_allows_unix_for_proxy_ssrf() -> TestResult {
    let dyn_pp = ProxyPassRewriter::compile("http://$arg_up", LocationModifier::Prefix, "/")?;
    let tables = VarTables::default();
    for bad_up in [
        "",
        "user@evil.com",
        "evil.com/smuggled",
        "evil.com?q=1",
        "evil.com#frag",
        "evil.com\\bad",
        "evil.com\r\nX-Inject: 1",
        "evil.com:8080 ",
        "unix:",
        "unix:/tmp/bad\\sock",
        "unix:/tmp/bad?sock",
    ] {
        let args = format!("up={bad_up}");
        let ctx = RequestVarContext {
            uri: "/api",
            args: &args,
            ..RequestVarContext::default()
        };
        let mut bag = LazyVarBag::new();
        let mut eng = VarEngine::new(&tables, &ctx, &mut bag);
        assert!(
            matches!(
                ProxyPassRewriter::rewrite(&dyn_pp, "/api", &mut eng, false),
                Err(RouterError::InvalidProxyPass { .. })
            ),
            "expected dynamic upstream authority '{bad_up}' to be rejected"
        );
    }

    // Dynamic `unix:<non-empty-path>` returns `Ok(ResolvedProxyPass)` with `is_dynamic_host = true`
    // so `nginora-proxy`'s `upstream_peer` SSRF guard rejects it with `502 Bad Gateway`.
    let dyn_uds_ctx = RequestVarContext {
        uri: "/api",
        args: "up=unix:/tmp/nginora-admin.sock",
        ..RequestVarContext::default()
    };
    let mut dyn_uds_bag = LazyVarBag::new();
    let mut dyn_uds_eng = VarEngine::new(&tables, &dyn_uds_ctx, &mut dyn_uds_bag);
    let dyn_uds_res = ProxyPassRewriter::rewrite(&dyn_pp, "/api", &mut dyn_uds_eng, false)?;
    assert_eq!(dyn_uds_res.authority, "unix:/tmp/nginora-admin.sock");
    assert!(dyn_uds_res.is_dynamic_host);

    let ok_ctx = RequestVarContext {
        uri: "/api",
        args: "up=198.51.100.5:8080",
        ..RequestVarContext::default()
    };
    let mut ok_bag = LazyVarBag::new();
    let mut ok_eng = VarEngine::new(&tables, &ok_ctx, &mut ok_bag);
    let resolved = ProxyPassRewriter::rewrite(&dyn_pp, "/api", &mut ok_eng, false)?;
    assert_eq!(resolved.authority, "198.51.100.5:8080");
    assert!(resolved.is_dynamic_host);

    // Static UDS `proxy_pass` remains supported when `!is_dynamic_host`.
    let static_uds = ProxyPassRewriter::compile(
        "http://unix:/tmp/app.sock:/api/",
        LocationModifier::Prefix,
        "/",
    )?;
    let mut uds_bag = LazyVarBag::new();
    let mut uds_eng = VarEngine::new(&tables, &ok_ctx, &mut uds_bag);
    let uds_res = ProxyPassRewriter::rewrite(&static_uds, "/api/v1", &mut uds_eng, false)?;
    assert_eq!(uds_res.authority, "unix:/tmp/app.sock");
    assert!(!uds_res.is_dynamic_host);
    Ok(())
}

#[test]
fn audit_043_post_rewrite_normalization_avoids_double_decode_of_percent_sequences() -> TestResult {
    // 1. Direct `normalize_rewritten_path` preserves `%2e`/`%2f` while rejecting NUL and resolving
    //    literal `/./` & `/../` dot-segments.
    assert_eq!(
        normalize_rewritten_path("/prefix/%2e%2e/etc/passwd", true)?,
        "/prefix/%2e%2e/etc/passwd"
    );
    assert_eq!(
        normalize_rewritten_path("/prefix/sub/../ok", true)?,
        "/prefix/ok"
    );
    assert_eq!(
        normalize_rewritten_path("/bad%00path", true),
        Err(UriNormalizeError::EmbeddedNul)
    );
    assert_eq!(
        normalize_rewritten_path("/bad\0path", true),
        Err(UriNormalizeError::EmbeddedNul)
    );
    assert_eq!(
        normalize_rewritten_path("/a/../../b", true),
        Err(UriNormalizeError::PathTraversal)
    );

    // 2. Client double-encoded `%252e%252e` decoded once on ingress to `%2e%2e` must NOT traverse
    //    out of `/prefix/` when rewritten via `rewrite ^/(.*)$ /prefix/$1 break;`.
    let norm = normalize_request_uri("/%252e%252e/secret", true)?;
    assert_eq!(norm.uri, "/%2e%2e/secret");

    let tables = VarTables::default();
    let ctx = RequestVarContext {
        uri: &norm.uri,
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut eng = VarEngine::new(&tables, &ctx, &mut bag);

    let rule = CompiledRewriteRule::compile(&RewriteRule {
        pattern: "^/(.*)$".to_owned(),
        replacement: "/prefix/$1".to_owned(),
        flag: RewriteFlag::Break,
    })?;
    let outcome = rule.evaluate(&mut eng);
    assert_eq!(
        outcome,
        Some(RewriteOutcome::Break {
            new_uri: "/prefix/%2e%2e/secret".to_owned(),
        })
    );
    Ok(())
}

#[test]
fn audit_064_router_regex_bounds_set_cookie_inherit_and_escaped_map_keys() -> TestResult {
    // 1. Bounded single regex & aggregate RegexSet in LocationRouter / VirtualHostRouter / VarTables.
    let huge_pat = "[a-z0-9_-]{1000}{200}".to_owned();
    assert!(
        LocationRouter::compile(&[LocationConfig {
            modifier: LocationModifier::RegexCaseSensitive,
            pattern: huge_pat.clone(),
            ..LocationConfig::default()
        }])
        .is_err()
    );

    let mut locs = Vec::new();
    for idx in 0..80 {
        locs.push(LocationConfig {
            modifier: LocationModifier::RegexCaseSensitive,
            pattern: format!("^/p{idx}/[a-z0-9_]{{200}}{{10}}"),
            ..LocationConfig::default()
        });
    }
    assert!(LocationRouter::compile(&locs).is_err());

    let vhost_names = vec![format!("~{huge_pat}")];
    assert!(
        VirtualHostRouter::compile(&[VirtualHostEntry {
            server_id: ServerId(0),
            server_names: &vhost_names,
            default_server: true,
        }])
        .is_err()
    );

    assert!(
        VarTables::compile(
            &[MapConfig {
                source: "$uri".to_owned(),
                target: "mapped".to_owned(),
                default_value: None,
                hostnames: false,
                entries: vec![(format!("~{huge_pat}"), "hit".to_owned())],
            }],
            &[],
            &[],
        )
        .is_err()
    );

    // 2. Escaped `\~` map keys match literally rather than compiling as regexes.
    let escaped_tables = VarTables::compile(
        &[MapConfig {
            source: "$uri".to_owned(),
            target: "lit_out".to_owned(),
            default_value: Some("miss".to_owned()),
            hostnames: false,
            entries: vec![(r"\~[unclosed".to_owned(), "escaped_hit".to_owned())],
        }],
        &[],
        &[],
    )?;
    let ctx = RequestVarContext {
        uri: "~[unclosed",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut eng = VarEngine::new(&escaped_tables, &ctx, &mut bag);
    assert_eq!(eng.get("$lit_out"), "escaped_hit");

    // 3. `resolve_inherited_headers` with `inherit = true` preserves multiple `Set-Cookie` headers.
    let parent = vec![
        HeaderDirective {
            name: "Set-Cookie".to_owned(),
            value: "p=1; Path=/".to_owned(),
            always: true,
            inherit: false,
        },
        HeaderDirective {
            name: "X-Frame-Options".to_owned(),
            value: "DENY".to_owned(),
            always: false,
            inherit: false,
        },
    ];
    let child = vec![
        HeaderDirective {
            name: "Set-Cookie".to_owned(),
            value: "c1=2; Path=/".to_owned(),
            always: true,
            inherit: true,
        },
        HeaderDirective {
            name: "Set-Cookie".to_owned(),
            value: "c2=3; Path=/".to_owned(),
            always: true,
            inherit: true,
        },
        HeaderDirective {
            name: "X-Frame-Options".to_owned(),
            value: "SAMEORIGIN".to_owned(),
            always: false,
            inherit: true,
        },
    ];
    let merged = resolve_inherited_headers(&parent, &child);
    let cookies: Vec<&str> = merged
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
        .map(|h| h.value.as_str())
        .collect();
    assert_eq!(cookies, vec!["p=1; Path=/", "c1=2; Path=/", "c2=3; Path=/"]);
    let xfo: Vec<&str> = merged
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("x-frame-options"))
        .map(|h| h.value.as_str())
        .collect();
    assert_eq!(xfo, vec!["SAMEORIGIN"]);
    Ok(())
}
