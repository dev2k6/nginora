//! Pure-Rust opt-in Apache `.htaccess` discovery, bounded mtime cache, and rule evaluator.
//!
//! Supported `AllowOverride` categories:
//! - `Limit`: `Order`, `Allow from`, `Deny from`, `Require all`, `Require ip`, `Require not ip`
//! - `AuthConfig`: `AuthType Basic`, `AuthName`, `AuthUserFile`, `Require valid-user`
//! - `FileInfo`: `Header [always] set|append|add|unset`, `Redirect`, `RedirectMatch`,
//!   `RewriteEngine`, `RewriteBase`, `RewriteCond`, `RewriteRule`, `ErrorDocument`
//! - `Indexes`: `DirectoryIndex`
//! - `Options`: `Options [+|-]Indexes`
//!
//! Security & runtime invariants:
//! - Zero blocking filesystem calls on Tokio worker threads (`resolve_for_uri` and file-test
//!   evaluation run inside `tokio::task::spawn_blocking`).
//! - Strict canonical `doc_root` containment and `is_hidden_ht_path` (`403` for `.ht*`).
//! - Linear-time `regex::RegexBuilder` only (zero ReDoS/backtracking).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use http::header::HeaderName;
use http::{HeaderValue, StatusCode};
use ipnet::IpNet;
use nginora_config::HtaccessConfig;
use pingora_http::ResponseHeader;
use regex::{Regex, RegexBuilder};

use crate::auth::{AuthOutcome, HtpasswdVerifier};

/// Maximum cached directory `.htaccess` entries in [`HtaccessCache`].
pub const MAX_HTACCESS_CACHE_ENTRIES: usize = 4096;

/// Maximum `.htaccess` file size accepted (`256 KiB`).
const MAX_HTACCESS_FILE_BYTES: u64 = 256 * 1024;

/// Maximum `RewriteRule` pass iterations per request (`N`/`DPI` safety bound).
const MAX_HTACCESS_REWRITE_DEPTH: usize = 10;

/// Returns `true` if any URI path segment starts with `.ht` (ASCII case-insensitive), such as
/// `/.htaccess` or `/sub/.htpasswd`, which MUST return `403 Forbidden` when `.htaccess` is enabled.
#[must_use]
pub fn is_hidden_ht_path(uri: &str) -> bool {
    let path_only = uri.split('?').next().unwrap_or(uri);
    path_only
        .split('/')
        .any(|seg| seg.len() >= 3 && seg.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(".ht")))
}

/// Apache `Header` mutation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HtaccessHeaderMode {
    Set,
    Append,
    Add,
    Unset,
}

/// Compiled `.htaccess` `Header [always] set|append|add|unset` instruction.
#[derive(Debug, Clone)]
pub struct HtaccessHeaderOp {
    pub mode: HtaccessHeaderMode,
    pub name: String,
    pub value: Option<String>,
    pub always: bool,
}

/// Apache `Order` directive evaluation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessOrder {
    /// `Order deny,allow` (Apache default: allow unless denied and not allowed).
    #[default]
    DenyAllow,
    /// `Order allow,deny` (deny unless allowed and not denied).
    AllowDeny,
}

#[derive(Debug, Clone)]
enum AccessTarget {
    All,
    Net(IpNet),
}

impl AccessTarget {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("all") {
            return Some(Self::All);
        }
        if let Ok(net) = s.parse::<IpNet>() {
            return Some(Self::Net(net));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Some(Self::Net(IpNet::from(ip)));
        }
        None
    }

    fn matches(&self, ip: IpAddr) -> bool {
        let canon = canonical_ip(ip);
        match self {
            Self::All => true,
            Self::Net(net) => net.contains(&canon),
        }
    }
}

#[derive(Debug, Clone)]
enum RequireRule {
    AllGranted,
    AllDenied,
    ValidUser,
    Ip { negate: bool, targets: Vec<IpNet> },
}

#[derive(Debug, Clone)]
struct RedirectRule {
    status: u16,
    pattern: String,
    regex: Option<Regex>,
    target: String,
}

#[derive(Debug, Clone)]
enum CondTest {
    Var(String),
}

#[derive(Debug, Clone)]
enum CondPattern {
    Regex(Regex),
    FileExists { negate: bool },
    DirExists { negate: bool },
}

#[derive(Debug, Clone)]
struct RewriteCondition {
    test: CondTest,
    pattern: CondPattern,
    or_next: bool,
}

#[derive(Debug, Clone)]
struct ApacheRewriteRule {
    regex: Regex,
    substitution: String,
    redirect_status: Option<u16>,
    last: bool,
    qsa: bool,
    forbidden: bool,
    gone: bool,
    base_dir: String,
}

#[derive(Debug, Clone)]
struct RewriteRuleBlock {
    conds: Vec<RewriteCondition>,
    rule: ApacheRewriteRule,
}

#[derive(Debug, Clone, Default)]
struct ParsedHtaccess {
    order: Option<AccessOrder>,
    allows: Vec<AccessTarget>,
    denies: Vec<AccessTarget>,
    requires: Vec<RequireRule>,
    auth_type_basic: bool,
    auth_name: Option<String>,
    auth_user_file: Option<PathBuf>,
    headers: Vec<HtaccessHeaderOp>,
    redirects: Vec<RedirectRule>,
    rewrite_engine: Option<bool>,
    rewrite_base: Option<String>,
    rewrites: Vec<RewriteRuleBlock>,
    directory_index: Option<Vec<String>>,
    options_indexes: Option<bool>,
    error_documents: Vec<(u16, String)>,
}

#[derive(Debug, Clone)]
struct CachedHtaccessDir {
    exists: bool,
    mtime: Option<SystemTime>,
    len: u64,
    parsed: ParsedHtaccess,
}

#[derive(Debug, Clone)]
struct CachedHtpasswd {
    mtime: Option<SystemTime>,
    len: u64,
    verifier: Arc<HtpasswdVerifier>,
}

/// Bounded mtime-validated cache for parsed `.htaccess` files and `AuthUserFile` verifiers.
#[derive(Debug, Default)]
pub struct HtaccessCache {
    dirs: Mutex<BTreeMap<PathBuf, CachedHtaccessDir>>,
    htpasswd: Mutex<BTreeMap<PathBuf, CachedHtpasswd>>,
}

/// Effective merged `.htaccess` state along directory ancestry inside `doc_root`.
#[derive(Debug, Clone, Default)]
pub struct EffectiveHtaccess {
    order: AccessOrder,
    has_legacy_acl: bool,
    allows: Vec<AccessTarget>,
    denies: Vec<AccessTarget>,
    requires: Vec<RequireRule>,
    has_auth_type_basic: bool,
    pub auth_verifier: Option<Arc<HtpasswdVerifier>>,
    pub auth_realm: String,
    pub headers: Vec<HtaccessHeaderOp>,
    redirects: Vec<RedirectRule>,
    rewrite_engine: bool,
    rewrite_base: Option<String>,
    rewrites: Vec<RewriteRuleBlock>,
    pub directory_index: Option<Vec<String>>,
    pub options_indexes: Option<bool>,
    pub error_documents: Vec<(u16, String)>,
    canonical_root: Option<PathBuf>,
}

/// Result of evaluating merged `.htaccess` rules against an incoming HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HtaccessOutcome {
    /// Proceed (optionally with an internal URI/query rewrite).
    Proceed {
        rewritten_uri: Option<String>,
        rewritten_query: Option<String>,
    },
    /// Reject with an HTTP status (e.g., `401`, `403`, `410`).
    Reject {
        status: u16,
        www_authenticate: Option<String>,
    },
    /// Issue an HTTP redirect (`301`/`302`/`303`/`307`/`308`).
    Redirect { status: u16, location: String },
}

/// Borrowed HTTP request attributes used while evaluating `.htaccess` rules.
#[derive(Debug, Clone, Copy)]
pub struct HtaccessRequest<'a> {
    pub client_ip: IpAddr,
    pub uri: &'a str,
    pub query: &'a str,
    pub host: &'a str,
    pub user_agent: &'a str,
    pub referer: &'a str,
    pub is_https: bool,
    pub authorization: Option<&'a str>,
}

impl HtaccessCache {
    /// Creates an empty `.htaccess` cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Discovers, caches, and merges all `.htaccess` files from `doc_root` down to the deepest
    /// existing ancestor directory matching `normalized_uri`, strictly off Tokio worker threads.
    pub async fn resolve_for_uri(
        &self,
        doc_root: &Path,
        normalized_uri: &str,
        cfg: &HtaccessConfig,
    ) -> EffectiveHtaccess {
        if !cfg.enabled {
            return EffectiveHtaccess::default();
        }
        self.resolve_cached_sync_wrapper(doc_root, normalized_uri, cfg)
            .await
    }

    async fn resolve_cached_sync_wrapper(
        &self,
        doc_root: &Path,
        normalized_uri: &str,
        cfg: &HtaccessConfig,
    ) -> EffectiveHtaccess {
        let doc_root_owned = doc_root.to_path_buf();
        let uri_owned = normalized_uri.to_owned();
        let cfg_copy = cfg.clone();

        let Ok(dirs_meta) = tokio::task::spawn_blocking(move || {
            let Ok(canon_root) = std::fs::canonicalize(&doc_root_owned) else {
                return (None, Vec::new());
            };
            let rel_trimmed = uri_owned.trim_start_matches('/');
            let mut dirs_to_check: Vec<(PathBuf, String)> =
                vec![(canon_root.clone(), "/".to_owned())];
            let mut cur_dir = canon_root.clone();
            let mut cur_rel_url = String::from("/");

            for seg in rel_trimmed.split('/').filter(|s| !s.is_empty()) {
                if seg == "." || seg == ".." || seg.contains('\0') {
                    break;
                }
                let candidate = cur_dir.join(seg);
                if candidate.is_dir()
                    && let Ok(canon_sub) = std::fs::canonicalize(&candidate)
                    && canon_sub.starts_with(&canon_root)
                {
                    cur_dir = canon_sub;
                    if !cur_rel_url.ends_with('/') {
                        cur_rel_url.push('/');
                    }
                    cur_rel_url.push_str(seg);
                    if !cur_rel_url.ends_with('/') {
                        cur_rel_url.push('/');
                    }
                    dirs_to_check.push((cur_dir.clone(), cur_rel_url.clone()));
                } else {
                    break;
                }
            }

            let mut out = Vec::with_capacity(dirs_to_check.len());
            for (dir, base_url) in dirs_to_check {
                let ht_path = dir.join(".htaccess");
                let meta = std::fs::symlink_metadata(&ht_path)
                    .ok()
                    .filter(|m| !m.file_type().is_symlink() && m.is_file());
                let (exists, mtime, len) = match meta {
                    Some(m) => (true, m.modified().ok(), m.len()),
                    None => (false, None, 0),
                };
                out.push((dir, base_url, exists, mtime, len));
            }
            (Some(canon_root), out)
        })
        .await
        else {
            return EffectiveHtaccess::default();
        };

        let (Some(canon_root), entries) = dirs_meta else {
            return EffectiveHtaccess::default();
        };

        let mut indexed_layers: Vec<(usize, ParsedHtaccess, String)> =
            Vec::with_capacity(entries.len());
        let mut stale_dirs: Vec<(PathBuf, String, Option<SystemTime>, u64)> = Vec::new();
        {
            if let Ok(guard) = self.dirs.lock() {
                for (idx, (dir, base_url, exists, mtime, len)) in entries.into_iter().enumerate() {
                    if let Some(cached) = guard.get(&dir)
                        && cached.exists == exists
                        && cached.mtime == mtime
                        && cached.len == len
                    {
                        if cached.exists {
                            indexed_layers.push((idx, cached.parsed.clone(), base_url));
                        }
                        continue;
                    }
                    if !exists {
                        stale_dirs.push((dir, format!("{idx}\0{base_url}"), mtime, 0));
                    } else {
                        stale_dirs.push((dir, format!("{idx}\0{base_url}"), mtime, len));
                    }
                }
            }
        }

        if !stale_dirs.is_empty() {
            let loaded = tokio::task::spawn_blocking(move || {
                let mut res = Vec::with_capacity(stale_dirs.len());
                for (dir, tagged_base, mtime, len) in stale_dirs {
                    let parsed = if len > 0 {
                        load_dir_htaccess_sync(&dir).unwrap_or_default()
                    } else {
                        ParsedHtaccess::default()
                    };
                    res.push((dir, tagged_base, len > 0, mtime, len, parsed));
                }
                res
            })
            .await
            .unwrap_or_default();

            if let Ok(mut guard) = self.dirs.lock() {
                for (dir, tagged_base, exists, mtime, len, parsed) in loaded {
                    if guard.len() >= MAX_HTACCESS_CACHE_ENTRIES
                        && !guard.contains_key(&dir)
                        && let Some(first_k) = guard.keys().next().cloned()
                    {
                        guard.remove(&first_k);
                    }
                    guard.insert(
                        dir,
                        CachedHtaccessDir {
                            exists,
                            mtime,
                            len,
                            parsed: parsed.clone(),
                        },
                    );
                    if exists {
                        let base_url = tagged_base
                            .split_once('\0')
                            .map_or_else(String::new, |(_, b)| b.to_owned());
                        let idx = tagged_base
                            .split_once('\0')
                            .and_then(|(i, _)| i.parse::<usize>().ok())
                            .unwrap_or(usize::MAX);
                        indexed_layers.push((idx, parsed, base_url));
                    }
                }
            }
        }

        indexed_layers.sort_by_key(|(idx, _, _)| *idx);
        let layers: Vec<(ParsedHtaccess, String)> =
            indexed_layers.into_iter().map(|(_, p, b)| (p, b)).collect();

        let mut eff = EffectiveHtaccess {
            canonical_root: Some(canon_root.clone()),
            ..EffectiveHtaccess::default()
        };
        let mut active_auth_type_basic = false;
        let mut active_auth_file: Option<PathBuf> = None;
        for (parsed, base_url) in &layers {
            merge_htaccess_layer(&mut eff, parsed, base_url, &cfg_copy);
            if cfg_copy.allow_auth_config {
                if parsed.auth_type_basic {
                    active_auth_type_basic = true;
                }
                if let Some(ref name) = parsed.auth_name {
                    eff.auth_realm = name.clone();
                }
                if let Some(ref f) = parsed.auth_user_file {
                    active_auth_file = Some(f.clone());
                }
            }
        }
        if cfg_copy.allow_auth_config && active_auth_type_basic {
            eff.has_auth_type_basic = true;
            if let Some(auth_path) = active_auth_file {
                let realm = if eff.auth_realm.is_empty() {
                    "Restricted Area".to_owned()
                } else {
                    eff.auth_realm.clone()
                };
                eff.auth_realm = realm.clone();
                eff.auth_verifier = self
                    .load_htpasswd_cached(&auth_path, &realm, &canon_root)
                    .await;
            }
        }
        eff
    }

    async fn load_htpasswd_cached(
        &self,
        path: &Path,
        realm: &str,
        canon_root: &Path,
    ) -> Option<Arc<HtpasswdVerifier>> {
        let p_meta = path.to_path_buf();
        let root_owned = canon_root.to_path_buf();
        let (canon_auth, metadata) = tokio::task::spawn_blocking(move || {
            let canon = std::fs::canonicalize(&p_meta).ok()?;
            if !canon.starts_with(&root_owned) {
                return None;
            }
            let m = std::fs::metadata(&canon).ok()?;
            if !m.is_file() {
                return None;
            }
            Some((canon, m))
        })
        .await
        .ok()
        .flatten()?;

        if let Ok(guard) = self.htpasswd.lock()
            && let Some(entry) = guard.get(&canon_auth)
            && entry.mtime == metadata.modified().ok()
            && entry.len == metadata.len()
            && entry.verifier.realm() == realm
        {
            return Some(Arc::clone(&entry.verifier));
        }

        let p_read = canon_auth.clone();
        let realm_owned = realm.to_owned();
        let expected_metadata = metadata.clone();
        let verifier = tokio::task::spawn_blocking(move || {
            HtpasswdVerifier::from_file_blocking_verified(realm_owned, &p_read, &expected_metadata)
                .ok()
        })
        .await
        .ok()
        .flatten()
        .map(Arc::new)?;

        if let Ok(mut guard) = self.htpasswd.lock() {
            if guard.len() >= MAX_HTACCESS_CACHE_ENTRIES
                && !guard.contains_key(&canon_auth)
                && let Some(first_k) = guard.keys().next().cloned()
            {
                guard.remove(&first_k);
            }
            guard.insert(
                canon_auth,
                CachedHtpasswd {
                    mtime: metadata.modified().ok(),
                    len: metadata.len(),
                    verifier: Arc::clone(&verifier),
                },
            );
        }
        Some(verifier)
    }
}

impl EffectiveHtaccess {
    /// Returns `true` if no `.htaccess` directives took effect.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.has_legacy_acl
            && !self.has_auth_type_basic
            && self.requires.is_empty()
            && self.auth_verifier.is_none()
            && self.headers.is_empty()
            && self.redirects.is_empty()
            && (!self.rewrite_engine || self.rewrites.is_empty())
            && self.directory_index.is_none()
            && self.options_indexes.is_none()
            && self.error_documents.is_empty()
    }

    /// Evaluates merged `.htaccess` Limit ACL, AuthConfig Basic Auth, Redirect/RedirectMatch, and
    /// `RewriteCond`/`RewriteRule` safely using `tokio::task::spawn_blocking` only when needed.
    pub async fn evaluate(&self, req: &HtaccessRequest<'_>) -> HtaccessOutcome {
        if !self.check_ip_access(req.client_ip) {
            return HtaccessOutcome::Reject {
                status: 403,
                www_authenticate: None,
            };
        }

        let requires_valid_user = self
            .requires
            .iter()
            .any(|r| matches!(r, RequireRule::ValidUser));
        if requires_valid_user || self.has_auth_type_basic {
            let Some(ref verifier) = self.auth_verifier else {
                return HtaccessOutcome::Reject {
                    status: 500,
                    www_authenticate: None,
                };
            };
            match verifier
                .authenticate_authorization_header(req.authorization)
                .await
            {
                AuthOutcome::Authenticated(_) => {}
                AuthOutcome::Challenge(ch) => {
                    return HtaccessOutcome::Reject {
                        status: ch.status,
                        www_authenticate: ch.www_authenticate,
                    };
                }
            }
        }

        for r in &self.redirects {
            if let Some(ref re) = r.regex {
                if let Some(caps) = re.captures(req.uri) {
                    if r.status == 410 {
                        return HtaccessOutcome::Reject {
                            status: 410,
                            www_authenticate: None,
                        };
                    }
                    let mut expanded = String::new();
                    caps.expand(&r.target, &mut expanded);
                    return HtaccessOutcome::Redirect {
                        status: r.status,
                        location: expanded,
                    };
                }
            } else if req.uri == r.pattern
                || req
                    .uri
                    .starts_with(&format!("{}/", r.pattern.trim_end_matches('/')))
            {
                if r.status == 410 {
                    return HtaccessOutcome::Reject {
                        status: 410,
                        www_authenticate: None,
                    };
                }
                let base = r.pattern.trim_end_matches('/');
                let suffix = if base.is_empty() {
                    req.uri
                } else {
                    req.uri.strip_prefix(base).unwrap_or("")
                };
                let dst = if suffix.is_empty() {
                    r.target.clone()
                } else {
                    format!("{}{}", r.target.trim_end_matches('/'), suffix)
                };
                return HtaccessOutcome::Redirect {
                    status: r.status,
                    location: dst,
                };
            }
        }

        if self.rewrite_engine && !self.rewrites.is_empty() {
            let needs_fs = self.rewrites.iter().any(|rb| {
                rb.conds.iter().any(|c| {
                    matches!(
                        c.pattern,
                        CondPattern::FileExists { .. } | CondPattern::DirExists { .. }
                    )
                })
            });
            if needs_fs {
                let cloned = self.clone();
                let owned_req = OwnedHtaccessReq {
                    uri: req.uri.to_owned(),
                    query: req.query.to_owned(),
                    host: req.host.to_owned(),
                    user_agent: req.user_agent.to_owned(),
                    referer: req.referer.to_owned(),
                    is_https: req.is_https,
                };
                if let Ok(out) =
                    tokio::task::spawn_blocking(move || cloned.eval_rewrites_sync(&owned_req)).await
                {
                    return out;
                }
            } else {
                let owned_req = OwnedHtaccessReq {
                    uri: req.uri.to_owned(),
                    query: req.query.to_owned(),
                    host: req.host.to_owned(),
                    user_agent: req.user_agent.to_owned(),
                    referer: req.referer.to_owned(),
                    is_https: req.is_https,
                };
                return self.eval_rewrites_sync(&owned_req);
            }
        }

        HtaccessOutcome::Proceed {
            rewritten_uri: None,
            rewritten_query: None,
        }
    }

    fn check_ip_access(&self, ip: IpAddr) -> bool {
        if self.has_legacy_acl {
            let allow_matched = self.allows.iter().any(|t| t.matches(ip));
            let deny_matched = self.denies.iter().any(|t| t.matches(ip));
            let legacy_ok = match self.order {
                AccessOrder::DenyAllow => !deny_matched || allow_matched,
                AccessOrder::AllowDeny => allow_matched && !deny_matched,
            };
            if !legacy_ok {
                return false;
            }
        }

        for req_rule in &self.requires {
            match req_rule {
                RequireRule::AllDenied => return false,
                RequireRule::AllGranted | RequireRule::ValidUser => {}
                RequireRule::Ip { negate, targets } => {
                    let canon = canonical_ip(ip);
                    let any_match = targets.iter().any(|net| net.contains(&canon));
                    if (*negate && any_match) || (!*negate && !any_match) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn eval_rewrites_sync(&self, req: &OwnedHtaccessReq) -> HtaccessOutcome {
        let mut cur_uri = req.uri.clone();
        let mut cur_query = req.query.to_owned();
        let mut rewritten = false;

        for _pass in 0..MAX_HTACCESS_REWRITE_DEPTH {
            let mut matched_this_pass = false;
            for block in &self.rewrites {
                let rel_path = strip_rule_base(&cur_uri, &block.rule.base_dir);
                let Some(caps) = block.rule.regex.captures(rel_path) else {
                    continue;
                };
                if !eval_conds_sync(
                    &block.conds,
                    req,
                    &cur_uri,
                    &cur_query,
                    self.canonical_root.as_deref(),
                ) {
                    continue;
                }
                if block.rule.forbidden {
                    return HtaccessOutcome::Reject {
                        status: 403,
                        www_authenticate: None,
                    };
                }
                if block.rule.gone {
                    return HtaccessOutcome::Reject {
                        status: 410,
                        www_authenticate: None,
                    };
                }
                if block.rule.substitution == "-" {
                    if block.rule.last {
                        return HtaccessOutcome::Proceed {
                            rewritten_uri: rewritten.then_some(cur_uri),
                            rewritten_query: rewritten.then_some(cur_query),
                        };
                    }
                    continue;
                }

                let mut target = String::new();
                caps.expand(&block.rule.substitution, &mut target);
                if !target.starts_with('/')
                    && !target.starts_with("http://")
                    && !target.starts_with("https://")
                {
                    let base = self.rewrite_base.as_deref().unwrap_or(&block.rule.base_dir);
                    let clean_base = base.trim_end_matches('/');
                    target = if clean_base.is_empty() {
                        format!("/{target}")
                    } else {
                        format!("{clean_base}/{target}")
                    };
                }

                let (new_path, inline_q) = target
                    .split_once('?')
                    .map_or((target.as_str(), ""), |(p, q)| (p, q));
                let next_query = if block.rule.qsa && !cur_query.is_empty() {
                    if inline_q.is_empty() {
                        cur_query.clone()
                    } else {
                        format!("{inline_q}&{cur_query}")
                    }
                } else if target.contains('?') {
                    inline_q.to_owned()
                } else {
                    cur_query.clone()
                };

                if let Some(status) = block.rule.redirect_status {
                    let loc = if next_query.is_empty() {
                        new_path.to_owned()
                    } else {
                        format!("{new_path}?{next_query}")
                    };
                    return HtaccessOutcome::Redirect {
                        status,
                        location: loc,
                    };
                }

                cur_uri = new_path.to_owned();
                cur_query = next_query;
                rewritten = true;
                matched_this_pass = true;
                if block.rule.last {
                    return HtaccessOutcome::Proceed {
                        rewritten_uri: Some(cur_uri),
                        rewritten_query: Some(cur_query),
                    };
                }
                break;
            }
            if !matched_this_pass {
                break;
            }
        }

        HtaccessOutcome::Proceed {
            rewritten_uri: rewritten.then_some(cur_uri),
            rewritten_query: rewritten.then_some(cur_query),
        }
    }
}

/// Applies merged `.htaccess` `Header` mutations (`set`/`append`/`add`/`unset`) to a response.
pub fn apply_htaccess_header_ops(resp: &mut ResponseHeader, status: u16, ops: &[HtaccessHeaderOp]) {
    for op in ops {
        if !op.always
            && !matches!(
                status,
                200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
            )
        {
            continue;
        }
        let Ok(hn) = HeaderName::from_bytes(op.name.as_bytes()) else {
            continue;
        };
        match op.mode {
            HtaccessHeaderMode::Unset => {
                resp.remove_header(&hn);
            }
            HtaccessHeaderMode::Set => {
                if let Some(ref val) = op.value
                    && let Ok(hv) = HeaderValue::from_str(val)
                {
                    let _ = resp.insert_header(hn, hv);
                }
            }
            HtaccessHeaderMode::Add => {
                if let Some(ref val) = op.value
                    && let Ok(hv) = HeaderValue::from_str(val)
                {
                    let _ = resp.append_header(hn, hv);
                }
            }
            HtaccessHeaderMode::Append => {
                if let Some(ref val) = op.value {
                    let combined = resp
                        .headers
                        .get(&hn)
                        .and_then(|v| v.to_str().ok())
                        .map_or_else(|| val.clone(), |existing| format!("{existing}, {val}"));
                    if let Ok(hv) = HeaderValue::from_str(&combined) {
                        let _ = resp.insert_header(hn, hv);
                    }
                }
            }
        }
    }
}

struct OwnedHtaccessReq {
    uri: String,
    query: String,
    host: String,
    user_agent: String,
    referer: String,
    is_https: bool,
}

fn eval_conds_sync(
    conds: &[RewriteCondition],
    req: &OwnedHtaccessReq,
    cur_uri: &str,
    cur_query: &str,
    canon_root: Option<&Path>,
) -> bool {
    if conds.is_empty() {
        return true;
    }
    let mut group_or = false;
    let mut overall = true;
    for cond in conds {
        let test_val = expand_apache_test(&cond.test, req, cur_uri, cur_query, canon_root);
        let matched = match &cond.pattern {
            CondPattern::Regex(re) => re.is_match(&test_val),
            CondPattern::FileExists { negate } => {
                let exists = canon_root
                    .and_then(|root| resolve_contained_fs(root, &test_val))
                    .is_some_and(|p| p.is_file());
                if *negate { !exists } else { exists }
            }
            CondPattern::DirExists { negate } => {
                let exists = canon_root
                    .and_then(|root| resolve_contained_fs(root, &test_val))
                    .is_some_and(|p| p.is_dir());
                if *negate { !exists } else { exists }
            }
        };

        if group_or {
            overall = overall || matched;
        } else {
            overall = overall && matched;
        }
        group_or = cond.or_next;
        if !overall && !group_or {
            return false;
        }
    }
    overall
}

fn expand_apache_test(
    test: &CondTest,
    req: &OwnedHtaccessReq,
    cur_uri: &str,
    cur_query: &str,
    _canon_root: Option<&Path>,
) -> String {
    match test {
        CondTest::Var(spec) => {
            let mut out = String::with_capacity(spec.len());
            let mut rest = spec.as_str();
            let https_str = if req.is_https { "on" } else { "off" };
            while let Some(start) = rest.find("%{") {
                if let Some(prefix) = rest.get(..start) {
                    out.push_str(prefix);
                }
                let after_open = rest.get(start + 2..).unwrap_or("");
                if let Some(end) = after_open.find('}') {
                    let var_name = after_open.get(..end).unwrap_or("");
                    let replacement = match var_name {
                        "REQUEST_URI" | "REQUEST_FILENAME" => Some(cur_uri),
                        "QUERY_STRING" => Some(cur_query),
                        "HTTP_HOST" => Some(req.host.as_str()),
                        "HTTP_USER_AGENT" => Some(req.user_agent.as_str()),
                        "HTTP_REFERER" => Some(req.referer.as_str()),
                        "HTTPS" => Some(https_str),
                        _ => None,
                    };
                    if let Some(val) = replacement {
                        out.push_str(val);
                    } else if let Some(lit) = rest.get(start..start + 2 + end + 1) {
                        out.push_str(lit);
                    }
                    rest = after_open.get(end + 1..).unwrap_or("");
                } else {
                    out.push_str("%{");
                    rest = after_open;
                }
            }
            out.push_str(rest);
            out
        }
    }
}

fn resolve_contained_fs(canon_root: &Path, uri_or_path: &str) -> Option<PathBuf> {
    if uri_or_path.contains('\0') {
        return None;
    }
    let rel = uri_or_path
        .strip_prefix(&canon_root.to_string_lossy().into_owned())
        .unwrap_or(uri_or_path)
        .trim_start_matches('/');
    let mut candidate = canon_root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(s) => candidate.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let canon = std::fs::canonicalize(&candidate).ok()?;
    canon.starts_with(canon_root).then_some(canon)
}

fn strip_rule_base<'a>(uri: &'a str, base_dir: &str) -> &'a str {
    let trimmed = uri.strip_prefix(base_dir).unwrap_or(uri);
    trimmed.trim_start_matches('/')
}

fn load_dir_htaccess_sync(dir: &Path) -> Option<ParsedHtaccess> {
    let path = dir.join(".htaccess");
    let expected = std::fs::symlink_metadata(&path).ok()?;
    if expected.file_type().is_symlink()
        || !expected.is_file()
        || expected.len() > MAX_HTACCESS_FILE_BYTES
    {
        return None;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
    }
    let mut file = options.open(&path).ok()?;
    let opened = file.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != expected.dev() || opened.ino() != expected.ino() {
            return None;
        }
    }
    #[cfg(not(unix))]
    if opened.len() != expected.len() || opened.modified().ok() != expected.modified().ok() {
        return None;
    }
    if !opened.is_file() || opened.len() > MAX_HTACCESS_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(opened.len()).ok()?);
    let mut limited = std::io::Read::take(&mut file, MAX_HTACCESS_FILE_BYTES + 1);
    std::io::Read::read_to_end(&mut limited, &mut bytes).ok()?;
    if bytes.len() as u64 > MAX_HTACCESS_FILE_BYTES {
        return None;
    }
    let content = String::from_utf8(bytes).ok()?;
    Some(parse_htaccess(&content, dir))
}

fn parse_htaccess(content: &str, dir: &Path) -> ParsedHtaccess {
    let mut parsed = ParsedHtaccess::default();
    let mut pending_conds: Vec<RewriteCondition> = Vec::new();
    let mut active_base = String::from("/");

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = tokenize_apache_line(trimmed);
        let Some(first) = tokens.first() else {
            continue;
        };
        let cmd = first.to_ascii_lowercase();
        let args = tokens.get(1..).unwrap_or(&[]);

        match cmd.as_str() {
            "order" => {
                if let Some(arg) = args.first() {
                    let norm = arg.to_ascii_lowercase().replace(' ', "");
                    if norm == "allow,deny" {
                        parsed.order = Some(AccessOrder::AllowDeny);
                    } else if norm == "deny,allow" {
                        parsed.order = Some(AccessOrder::DenyAllow);
                    }
                }
            }
            "allow" => {
                if args.first().is_some_and(|a| a.eq_ignore_ascii_case("from")) {
                    for tok in args.iter().skip(1) {
                        if let Some(t) = AccessTarget::parse(tok) {
                            parsed.allows.push(t);
                        }
                    }
                }
            }
            "deny" => {
                if args.first().is_some_and(|a| a.eq_ignore_ascii_case("from")) {
                    for tok in args.iter().skip(1) {
                        if let Some(t) = AccessTarget::parse(tok) {
                            parsed.denies.push(t);
                        }
                    }
                }
            }
            "require" => {
                if let Some(rule) = parse_require(args) {
                    parsed.requires.push(rule);
                }
            }
            "authtype" => {
                if let Some(t) = args.first() {
                    parsed.auth_type_basic = t.eq_ignore_ascii_case("basic");
                }
            }
            "authname" => {
                if let Some(name) = args.first() {
                    parsed.auth_name = Some(name.clone());
                }
            }
            "authuserfile" => {
                if let Some(p) = args.first() {
                    let candidate = Path::new(p);
                    let resolved = if candidate.is_absolute() {
                        candidate.to_path_buf()
                    } else {
                        dir.join(candidate)
                    };
                    parsed.auth_user_file = Some(resolved);
                }
            }
            "header" => {
                if let Some(op) = parse_header_op(args) {
                    parsed.headers.push(op);
                }
            }
            "redirect" => {
                if let Some(r) = parse_redirect(args, false) {
                    parsed.redirects.push(r);
                }
            }
            "redirectmatch" => {
                if let Some(r) = parse_redirect(args, true) {
                    parsed.redirects.push(r);
                }
            }
            "rewriteengine" => {
                if let Some(arg) = args.first() {
                    parsed.rewrite_engine = Some(arg.eq_ignore_ascii_case("on"));
                }
            }
            "rewritebase" => {
                if let Some(arg) = args.first() {
                    active_base = arg.clone();
                    parsed.rewrite_base = Some(arg.clone());
                }
            }
            "rewritecond" => {
                if let Some(cond) = parse_rewrite_cond(args) {
                    pending_conds.push(cond);
                }
            }
            "rewriterule" => {
                if let Some(rule) = parse_rewrite_rule(args, &active_base) {
                    let conds = std::mem::take(&mut pending_conds);
                    parsed.rewrites.push(RewriteRuleBlock { conds, rule });
                } else {
                    pending_conds.clear();
                }
            }
            "directoryindex" => {
                if !args.is_empty() {
                    parsed.directory_index = Some(args.to_vec());
                }
            }
            "options" => {
                for tok in args {
                    if tok.eq_ignore_ascii_case("+indexes") || tok.eq_ignore_ascii_case("indexes") {
                        parsed.options_indexes = Some(true);
                    } else if tok.eq_ignore_ascii_case("-indexes") {
                        parsed.options_indexes = Some(false);
                    }
                }
            }
            "errordocument" => {
                if let (Some(code_s), Some(target)) = (args.first(), args.get(1))
                    && let Ok(code) = code_s.parse::<u16>()
                    && (400..=599).contains(&code)
                {
                    parsed.error_documents.push((code, target.clone()));
                }
            }
            _ => {}
        }
    }
    parsed
}

fn parse_require(args: &[String]) -> Option<RequireRule> {
    let mut iter = args.iter().map(|s| s.to_ascii_lowercase());
    let first = iter.next()?;
    let (negate, kw, rest_idx) = if first == "not" {
        (true, iter.next()?, 2_usize)
    } else {
        (false, first, 1_usize)
    };
    match kw.as_str() {
        "valid-user" => Some(RequireRule::ValidUser),
        "all" => {
            let arg = args.get(rest_idx)?;
            if arg.eq_ignore_ascii_case("granted") {
                Some(if negate {
                    RequireRule::AllDenied
                } else {
                    RequireRule::AllGranted
                })
            } else if arg.eq_ignore_ascii_case("denied") {
                Some(if negate {
                    RequireRule::AllGranted
                } else {
                    RequireRule::AllDenied
                })
            } else {
                None
            }
        }
        "ip" => {
            let mut targets = Vec::new();
            for raw in args.iter().skip(rest_idx) {
                if let Ok(net) = raw.parse::<IpNet>() {
                    targets.push(net);
                } else if let Ok(ip) = raw.parse::<IpAddr>() {
                    targets.push(IpNet::from(ip));
                }
            }
            (!targets.is_empty()).then_some(RequireRule::Ip { negate, targets })
        }
        _ => None,
    }
}

fn parse_header_op(args: &[String]) -> Option<HtaccessHeaderOp> {
    let (always, idx) = if args
        .first()
        .is_some_and(|a| a.eq_ignore_ascii_case("always"))
    {
        (true, 1_usize)
    } else {
        (false, 0_usize)
    };
    let mode_s = args.get(idx)?;
    let mode = match mode_s.to_ascii_lowercase().as_str() {
        "set" => HtaccessHeaderMode::Set,
        "append" => HtaccessHeaderMode::Append,
        "add" => HtaccessHeaderMode::Add,
        "unset" => HtaccessHeaderMode::Unset,
        _ => return None,
    };
    let name = args.get(idx + 1)?.clone();
    let value = if mode == HtaccessHeaderMode::Unset {
        None
    } else {
        Some(args.get(idx + 2)?.clone())
    };
    Some(HtaccessHeaderOp {
        mode,
        name,
        value,
        always,
    })
}

fn parse_redirect(args: &[String], is_regex: bool) -> Option<RedirectRule> {
    let first = args.first()?;
    let (status, idx) = match first.to_ascii_lowercase().as_str() {
        "permanent" => (301, 1),
        "temp" => (302, 1),
        "seeother" => (303, 1),
        "gone" => (410, 1),
        s => {
            if let Ok(code) = s.parse::<u16>()
                && (300..=499).contains(&code)
            {
                (code, 1)
            } else {
                (302, 0)
            }
        }
    };
    let pat = args.get(idx)?.clone();
    let target = if status == 410 {
        args.get(idx + 1).cloned().unwrap_or_default()
    } else {
        args.get(idx + 1)?.clone()
    };
    let regex = if is_regex {
        Some(Regex::new(&pat).ok()?)
    } else {
        None
    };
    Some(RedirectRule {
        status,
        pattern: pat,
        regex,
        target,
    })
}

fn parse_rewrite_cond(args: &[String]) -> Option<RewriteCondition> {
    let test_s = args.first()?;
    let pat_s = args.get(1)?;
    let flags_s = args.get(2).map(String::as_str).unwrap_or("");
    let (nocase, or_next) = parse_cond_flags(flags_s);
    let pattern = match pat_s.as_str() {
        "-f" => CondPattern::FileExists { negate: false },
        "!-f" => CondPattern::FileExists { negate: true },
        "-d" => CondPattern::DirExists { negate: false },
        "!-d" => CondPattern::DirExists { negate: true },
        raw => {
            let re = RegexBuilder::new(raw)
                .case_insensitive(nocase)
                .build()
                .ok()?;
            CondPattern::Regex(re)
        }
    };
    Some(RewriteCondition {
        test: CondTest::Var(test_s.clone()),
        pattern,
        or_next,
    })
}

fn parse_rewrite_rule(args: &[String], base_dir: &str) -> Option<ApacheRewriteRule> {
    let pat = args.first()?;
    let subst = args.get(1)?;
    let flags_s = args.get(2).map(String::as_str).unwrap_or("");
    let mut nocase = false;
    let mut last = false;
    let mut qsa = false;
    let mut forbidden = false;
    let mut gone = false;
    let mut redirect_status = None;

    let inner = flags_s.trim_matches(|c| c == '[' || c == ']');
    for f in inner.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if f.eq_ignore_ascii_case("nc") {
            nocase = true;
        } else if f.eq_ignore_ascii_case("l") || f.eq_ignore_ascii_case("last") {
            last = true;
        } else if f.eq_ignore_ascii_case("qsa") {
            qsa = true;
        } else if f.eq_ignore_ascii_case("f") || f.eq_ignore_ascii_case("forbidden") {
            forbidden = true;
        } else if f.eq_ignore_ascii_case("g") || f.eq_ignore_ascii_case("gone") {
            gone = true;
        } else if f.eq_ignore_ascii_case("r") {
            redirect_status = Some(302);
        } else if let Some(code_s) = f.strip_prefix("R=").or_else(|| f.strip_prefix("r="))
            && let Ok(code) = code_s.parse::<u16>()
            && (300..=308).contains(&code)
        {
            redirect_status = Some(code);
        }
    }

    let regex = RegexBuilder::new(pat)
        .case_insensitive(nocase)
        .build()
        .ok()?;
    Some(ApacheRewriteRule {
        regex,
        substitution: subst.clone(),
        redirect_status,
        last,
        qsa,
        forbidden,
        gone,
        base_dir: base_dir.to_owned(),
    })
}

fn parse_cond_flags(flags: &str) -> (bool, bool) {
    let inner = flags.trim_matches(|c| c == '[' || c == ']');
    let mut nocase = false;
    let mut or_next = false;
    for f in inner.split(',').map(str::trim) {
        if f.eq_ignore_ascii_case("nc") {
            nocase = true;
        } else if f.eq_ignore_ascii_case("or") {
            or_next = true;
        }
    }
    (nocase, or_next)
}

fn merge_htaccess_layer(
    eff: &mut EffectiveHtaccess,
    layer: &ParsedHtaccess,
    dir_base_url: &str,
    cfg: &HtaccessConfig,
) {
    if cfg.allow_limit {
        if let Some(order) = layer.order {
            eff.order = order;
            eff.has_legacy_acl = true;
        }
        if !layer.allows.is_empty() || !layer.denies.is_empty() {
            eff.has_legacy_acl = true;
            eff.allows.extend(layer.allows.iter().cloned());
            eff.denies.extend(layer.denies.iter().cloned());
        }
        if !layer.requires.is_empty() {
            eff.requires = layer.requires.clone();
        }
    }
    if cfg.allow_file_info {
        eff.headers.extend(layer.headers.iter().cloned());
        eff.redirects.extend(layer.redirects.iter().cloned());
        if let Some(eng) = layer.rewrite_engine {
            eff.rewrite_engine = eng;
        }
        if let Some(ref b) = layer.rewrite_base {
            eff.rewrite_base = Some(b.clone());
        }
        for rw in &layer.rewrites {
            let mut copy = rw.clone();
            if copy.rule.base_dir == "/" && dir_base_url != "/" {
                copy.rule.base_dir = dir_base_url.to_owned();
            }
            eff.rewrites.push(copy);
        }
        eff.error_documents
            .extend(layer.error_documents.iter().cloned());
    }
    if cfg.allow_indexes
        && let Some(ref di) = layer.directory_index
    {
        eff.directory_index = Some(di.clone());
    }
    if cfg.allow_options
        && let Some(oi) = layer.options_indexes
    {
        eff.options_indexes = Some(oi);
    }
}

fn tokenize_apache_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in line.chars() {
        if escape {
            cur.push(ch);
            in_token = true;
            escape = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escape = true;
            in_token = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            in_token = true;
            continue;
        }
        if ch.is_ascii_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut cur));
                in_token = false;
            }
            continue;
        }
        if ch == '#' && !in_token {
            break;
        }
        cur.push(ch);
        in_token = true;
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Validates HTTP status codes against `StatusCode::from_u16` when needed.
#[must_use]
pub fn is_valid_status(code: u16) -> bool {
    StatusCode::from_u16(code).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let p = std::env::temp_dir().join(format!(
                "nginora_htaccess_test_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p)?;
            Ok(Self(p))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hidden_ht_path_detection_is_strict() {
        assert!(is_hidden_ht_path("/.htaccess"));
        assert!(is_hidden_ht_path("/sub/.HTPASSWD"));
        assert!(is_hidden_ht_path("/.htgroup?foo=1"));
        assert!(!is_hidden_ht_path("/html/index.html"));
        assert!(!is_hidden_ht_path("/about/htaccess-guide"));
    }

    #[tokio::test]
    async fn htaccess_merges_hierarchically_and_respects_allow_override()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let root = dir.path();
        fs::create_dir_all(root.join("app/secret"))?;
        fs::write(
            root.join(".htaccess"),
            "Header set X-Root root\nRewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\n",
        )?;
        fs::write(
            root.join("app/.htaccess"),
            "Header append X-Root app\nDirectoryIndex home.html\nOptions -Indexes\nRewriteCond %{REQUEST_URI} ^/app/api/\nRewriteRule ^api/(.*)$ /v2/$1 [L]\n",
        )?;
        fs::write(root.join("app/secret/.htaccess"), "Require all denied\n")?;

        let cache = HtaccessCache::new();
        let cfg = HtaccessConfig {
            enabled: true,
            ..HtaccessConfig::default()
        };

        let eff_old = cache.resolve_for_uri(root, "/old", &cfg).await;
        assert_eq!(eff_old.headers.len(), 1);
        let redir = eff_old
            .evaluate(&HtaccessRequest {
                client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                uri: "/old",
                query: "",
                host: "example.com",
                user_agent: "test",
                referer: "",
                is_https: false,
                authorization: None,
            })
            .await;
        assert_eq!(
            redir,
            HtaccessOutcome::Redirect {
                status: 301,
                location: "/new".to_owned(),
            }
        );

        let eff_app = cache.resolve_for_uri(root, "/app/api/users", &cfg).await;
        assert_eq!(eff_app.directory_index, Some(vec!["home.html".to_owned()]));
        assert_eq!(eff_app.options_indexes, Some(false));
        let rw = eff_app
            .evaluate(&HtaccessRequest {
                client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                uri: "/app/api/users",
                query: "a=1",
                host: "example.com",
                user_agent: "test",
                referer: "",
                is_https: false,
                authorization: None,
            })
            .await;
        assert_eq!(
            rw,
            HtaccessOutcome::Proceed {
                rewritten_uri: Some("/v2/users".to_owned()),
                rewritten_query: Some("a=1".to_owned()),
            }
        );

        let eff_secret = cache.resolve_for_uri(root, "/app/secret/file", &cfg).await;
        let denied = eff_secret
            .evaluate(&HtaccessRequest {
                client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                uri: "/app/secret/file",
                query: "",
                host: "example.com",
                user_agent: "test",
                referer: "",
                is_https: false,
                authorization: None,
            })
            .await;
        assert_eq!(
            denied,
            HtaccessOutcome::Reject {
                status: 403,
                www_authenticate: None,
            }
        );

        // AllowOverride None ignores FileInfo + Limit + Indexes.
        let none_cfg = HtaccessConfig {
            enabled: true,
            allow_auth_config: false,
            allow_file_info: false,
            allow_limit: false,
            allow_indexes: false,
            allow_options: false,
        };
        let eff_none = cache
            .resolve_for_uri(root, "/app/secret/file", &none_cfg)
            .await;
        assert!(eff_none.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn htaccess_auth_user_file_validates_basic_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let root = dir.path();
        // Plain crypt/SHA1 htpasswd entry via `{SHA}` base64(sha1("secret"))
        use base64::Engine as _;
        use sha1::Digest as _;
        let digest = sha1::Sha1::digest(b"secret");
        let b64_hash = base64::engine::general_purpose::STANDARD.encode(digest);
        fs::write(root.join(".htpasswd"), format!("alice:{{SHA}}{b64_hash}\n"))?;
        fs::write(
            root.join(".htaccess"),
            "AuthType Basic\nAuthName \"Members\"\nAuthUserFile .htpasswd\nRequire valid-user\n",
        )?;

        let cache = HtaccessCache::new();
        let cfg = HtaccessConfig {
            enabled: true,
            ..HtaccessConfig::default()
        };
        let eff = cache.resolve_for_uri(root, "/private", &cfg).await;
        let unauth = eff
            .evaluate(&HtaccessRequest {
                client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                uri: "/private",
                query: "",
                host: "example.com",
                user_agent: "test",
                referer: "",
                is_https: false,
                authorization: None,
            })
            .await;
        assert!(matches!(
            unauth,
            HtaccessOutcome::Reject { status: 401, .. }
        ));

        let creds = base64::engine::general_purpose::STANDARD.encode("alice:secret");
        let auth_hdr = format!("Basic {creds}");
        let ok = eff
            .evaluate(&HtaccessRequest {
                client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                uri: "/private",
                query: "",
                host: "example.com",
                user_agent: "test",
                referer: "",
                is_https: false,
                authorization: Some(&auth_hdr),
            })
            .await;
        assert!(matches!(ok, HtaccessOutcome::Proceed { .. }));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn htaccess_symlink_is_not_loaded() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let root = dir.path();
        let outside = root
            .parent()
            .ok_or("test temp dir has no parent")?
            .join(format!(
                "nginora-htaccess-outside-{}-{}.conf",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
            ));
        fs::write(&outside, "Require all denied\n")?;
        std::os::unix::fs::symlink(&outside, root.join(".htaccess"))?;

        let cache = HtaccessCache::new();
        let effective = cache
            .resolve_for_uri(
                root,
                "/private",
                &HtaccessConfig {
                    enabled: true,
                    ..HtaccessConfig::default()
                },
            )
            .await;
        assert!(effective.is_empty());
        let _ = fs::remove_file(outside);
        Ok(())
    }
}
