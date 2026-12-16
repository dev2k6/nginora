//! `rewrite`, `return`, and safe declarative `if` evaluation engine.
//!
//! Matches `docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md` §4.5:
//! - Safe `if` executes strictly as an ordered guard predicate without creating a pseudo-location.
//! - Nginx truthiness: empty string `""` and `"0"` are falsy; all other values are truthy.
//! - `rewrite` preserves Nginx query string handling (`?` suffix suppresses appending original `$args`)
//!   and automatic `302` redirect when replacement starts with `http://`, `https://`, `$scheme`,
//!   or `${scheme}` (`NGN-SEC-049`).
//! - `NGN-SEC-024`: Re-runs `path::normalize_path` whenever `rewrite` updates `$uri` (`Last`,
//!   `Break`, `None`), returning [`RewriteOutcome::InvalidUri`] on NUL/traversal/missing `/`.
//! - `NGN-SEC-049` / `NGN-SEC-056`: Sanitizes `Location` redirect headers (percent-encoding `\`,
//!   `\r`, `\n`, `\0`, control chars, spaces, non-ASCII, and collapsing leading `//` on relative
//!   targets to prevent open redirects and CRLF injection).
//! - Enforces `MAX_INTERNAL_REDIRECTS = 10` to prevent infinite `rewrite ... last;` loops.

use bytes::{BufMut, BytesMut};
use nginora_config::{
    IfBlockConfig, IfCondition, ReturnDirective, RewriteFlag, RewriteRule, WafMode,
};
use regex::{Regex, RegexBuilder};
use smallvec::SmallVec;

use crate::path::{UriNormalizeError, normalize_rewritten_path, push_percent_encoded};
use crate::template::{HeaderTemplate, TemplateString, compile_header_templates};
use crate::vars::VarEngine;
use crate::{MAX_REGEX_DFA_SIZE_LIMIT, MAX_REGEX_SIZE_LIMIT, RouterError};

/// Maximum number of internal redirects (`rewrite ... last;`) permitted per request (matches Nginx).
pub const MAX_INTERNAL_REDIRECTS: u8 = 10;

/// Sanitizes an HTTP `Location` redirect target to prevent open redirects (`//evil.com`,
/// `/\evil.com`) and CRLF/control-byte header injection (`NGN-SEC-049`, `NGN-SEC-056`).
///
/// - For relative targets (not starting with `http://` or `https://`): collapses repeated
///   leading `/` (e.g. `//evil.com` -> `/evil.com`) and percent-encodes `\` (`%5C`),
///   control bytes (`\r`, `\n`, `\0`, `<= 0x20`, `>= 0x7F`), quotes, `<`, `>`.
/// - For absolute `http://` or `https://` targets: preserves `scheme://authority` while
///   percent-encoding `\`, control bytes, spaces, and non-ASCII bytes so raw CR/LF/NUL can
///   never appear in `ReturnAction::location`.
#[must_use]
pub fn sanitize_redirect_location(raw: &str) -> String {
    let is_absolute = starts_with_http_scheme(raw);
    let mut out = BytesMut::with_capacity(raw.len() + 8);

    if is_absolute {
        for &b in raw.as_bytes() {
            if is_safe_location_byte(b) {
                out.put_u8(b);
            } else {
                push_percent_encoded(b, &mut out);
            }
        }
    } else {
        // Relative target: collapse repeated leading `/` (`//evil.com` -> `/evil.com`)
        // while percent-encoding `\` (`/%5Cevil.com`) so browsers never treat it as
        // a scheme-relative cross-origin URL.
        let bytes = raw.as_bytes();
        let mut idx = 0usize;
        if bytes.first() == Some(&b'/') {
            out.put_u8(b'/');
            idx = 1;
            while bytes.get(idx) == Some(&b'/') {
                idx += 1;
            }
        }
        while let Some(&b) = bytes.get(idx) {
            if is_safe_location_byte(b) {
                out.put_u8(b);
            } else {
                push_percent_encoded(b, &mut out);
            }
            idx += 1;
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn starts_with_http_scheme(s: &str) -> bool {
    s.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || s.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

const fn is_safe_location_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7F && !matches!(b, b'\\' | b'"' | b'<' | b'>')
}

/// Compiled `return <code> [body_or_url];` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledReturn {
    /// HTTP status code (`200`, `301`, `302`, `403`, `444`, etc.).
    pub status: u16,
    /// Optional body text or redirect URL template.
    pub body_or_url: Option<TemplateString>,
}

impl CompiledReturn {
    /// Compiles a [`ReturnDirective`].
    #[must_use]
    pub fn compile(dir: &ReturnDirective) -> Self {
        Self {
            status: dir.status,
            body_or_url: dir.body_or_url.as_deref().map(TemplateString::compile),
        }
    }

    /// Evaluates the `return` directive against the current request variables.
    ///
    /// Sanitizes 3xx `Location` targets via [`sanitize_redirect_location`] (`NGN-SEC-049`, `NGN-SEC-056`).
    #[must_use]
    pub fn evaluate(&self, vars: &mut VarEngine<'_>) -> ReturnAction {
        let value = self.body_or_url.as_ref().map(|tpl| vars.render_string(tpl));
        let is_redirect = matches!(self.status, 301 | 302 | 303 | 307 | 308);
        ReturnAction {
            status: self.status,
            location: if is_redirect {
                value.as_deref().map(sanitize_redirect_location)
            } else {
                None
            },
            body: if is_redirect { None } else { value },
        }
    }
}

/// Evaluated immediate HTTP response or redirect action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnAction {
    /// HTTP status code.
    pub status: u16,
    /// Sanitized `Location` header value for 3xx redirects.
    pub location: Option<String>,
    /// Response body text for non-3xx responses.
    pub body: Option<String>,
}

/// Compiled `rewrite <regex> <replacement> [flag];` rule.
#[derive(Debug, Clone)]
pub struct CompiledRewriteRule {
    regex: Regex,
    replacement: TemplateString,
    flag: RewriteFlag,
    has_captures: bool,
    drop_original_args: bool,
    auto_redirect: bool,
    merge_slashes: bool,
}

impl CompiledRewriteRule {
    /// Compiles a [`RewriteRule`] using linear-time Rust `regex` (default `merge_slashes = true`).
    pub fn compile(rule: &RewriteRule) -> Result<Self, RouterError> {
        Self::compile_with_options(rule, true)
    }

    /// Compiles a [`RewriteRule`] with explicit `merge_slashes` normalization setting.
    pub fn compile_with_options(
        rule: &RewriteRule,
        merge_slashes: bool,
    ) -> Result<Self, RouterError> {
        let regex = RegexBuilder::new(&rule.pattern)
            .size_limit(MAX_REGEX_SIZE_LIMIT)
            .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
            .build()
            .map_err(|err| RouterError::InvalidRegex {
                pattern: rule.pattern.clone(),
                reason: err.to_string(),
            })?;
        let has_captures = regex.captures_len() > 1;
        let auto_redirect = rule.replacement.starts_with("http://")
            || rule.replacement.starts_with("https://")
            || rule.replacement.starts_with("$scheme")
            || rule.replacement.starts_with("${scheme}");

        let (clean_replacement, drop_original_args) =
            if let Some(stripped) = rule.replacement.strip_suffix('?') {
                (stripped, true)
            } else {
                (rule.replacement.as_str(), false)
            };

        Ok(Self {
            regex,
            replacement: TemplateString::compile(clean_replacement),
            flag: rule.flag,
            has_captures,
            drop_original_args,
            auto_redirect,
            merge_slashes,
        })
    }

    /// Evaluates this rewrite rule against `vars.current_uri()`.
    ///
    /// Returns `None` if the regex did not match. For internal rewrites (`Last`/`Break`/`None`),
    /// re-normalizes `new_uri` via `path::normalize_path` and returns [`RewriteOutcome::InvalidUri`]
    /// on NUL, path traversal, or missing leading `/` (`NGN-SEC-024`).
    pub fn evaluate(&self, vars: &mut VarEngine<'_>) -> Option<RewriteOutcome> {
        let uri_owned = vars.current_uri().to_owned();
        if self.has_captures {
            let caps = self.regex.captures(&uri_owned)?;
            let mut extracted = SmallVec::new();
            for group in 1..caps.len() {
                let text = caps.get(group).map_or("", |m| m.as_str());
                extracted.push(text.into());
            }
            vars.bag_mut().set_captures(extracted);
        } else if !self.regex.is_match(&uri_owned) {
            return None;
        }

        let mut rendered = BytesMut::with_capacity(64);
        vars.render_into(&self.replacement, &mut rendered);
        let rendered_str = String::from_utf8_lossy(&rendered).into_owned();

        let original_args = vars.current_args().to_owned();
        let (new_uri, new_args) =
            merge_rewrite_args(&rendered_str, &original_args, self.drop_original_args);

        let effective_flag = match self.flag {
            RewriteFlag::Permanent => RewriteFlag::Permanent,
            RewriteFlag::Redirect => RewriteFlag::Redirect,
            _ if self.auto_redirect => RewriteFlag::Redirect,
            other => other,
        };

        match effective_flag {
            RewriteFlag::Redirect => {
                let raw_url = format_uri_with_args(&new_uri, &new_args);
                Some(RewriteOutcome::Return(ReturnAction {
                    status: 302,
                    location: Some(sanitize_redirect_location(&raw_url)),
                    body: None,
                }))
            }
            RewriteFlag::Permanent => {
                let raw_url = format_uri_with_args(&new_uri, &new_args);
                Some(RewriteOutcome::Return(ReturnAction {
                    status: 301,
                    location: Some(sanitize_redirect_location(&raw_url)),
                    body: None,
                }))
            }
            RewriteFlag::Last | RewriteFlag::Break | RewriteFlag::None => {
                // `NGN-SEC-024` & `NGN-AUDIT-043`: Re-normalize post-rewrite `$uri` without
                // re-decoding already-decoded `%2e`/`%2f`/`%25` sequences!
                let normalized_uri = match normalize_rewritten_path(&new_uri, self.merge_slashes) {
                    Ok(u) if u.starts_with('/') => u,
                    Ok(_) => {
                        return Some(RewriteOutcome::InvalidUri(UriNormalizeError::InvalidStart));
                    }
                    Err(err) => return Some(RewriteOutcome::InvalidUri(err)),
                };
                vars.bag_mut().set_uri(normalized_uri.clone());
                vars.bag_mut().set_args(new_args);
                vars.bag_mut().invalidate_memo();
                match effective_flag {
                    RewriteFlag::Last => Some(RewriteOutcome::Last {
                        new_uri: normalized_uri,
                    }),
                    RewriteFlag::Break => Some(RewriteOutcome::Break {
                        new_uri: normalized_uri,
                    }),
                    _ => Some(RewriteOutcome::Continue {
                        new_uri: normalized_uri,
                    }),
                }
            }
        }
    }
}

/// Outcome of evaluating a single `rewrite` rule or sequence of rewrite/if/return directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteOutcome {
    /// URI was rewritten (and re-normalized) and processing should continue to subsequent rules.
    Continue {
        /// Updated normalized `$uri`.
        new_uri: String,
    },
    /// Stop rewrite phase and restart `location` matching with normalized `new_uri` (`last`).
    Last {
        /// Updated normalized `$uri` for the next location lookup.
        new_uri: String,
    },
    /// Stop rewrite phase and stay in the current `location` (`break`).
    Break {
        /// Updated normalized `$uri` (suppresses static `proxy_pass` URI replacement — Case 12).
        new_uri: String,
    },
    /// Immediately emit an HTTP response or 3xx redirect (`return`, `redirect`, `permanent`).
    Return(ReturnAction),
    /// Rewritten URI failed post-rewrite path normalization (NUL, traversal, missing leading `/`).
    InvalidUri(UriNormalizeError),
}

/// Compiled safe `if` condition.
#[derive(Debug, Clone)]
pub enum CompiledIfCondition {
    /// `($var)` — true iff non-empty and not `"0"`.
    Truthy(TemplateString),
    /// `($var = value)`.
    Equals {
        /// Variable template.
        var: TemplateString,
        /// Expected value template (supports `$var` interpolation as well as literals).
        value: TemplateString,
    },
    /// `($var != value)`.
    NotEquals {
        /// Variable template.
        var: TemplateString,
        /// Disallowed value template (supports `$var` interpolation as well as literals).
        value: TemplateString,
    },
    /// `($var ~ pattern)`, `~*`, `!~`, `!~*`.
    RegexMatch {
        /// Variable template.
        var: TemplateString,
        /// Compiled linear-time regex.
        regex: Regex,
        /// Negated (`!~` / `!~*`).
        negated: bool,
        /// Whether regex has capture groups.
        has_captures: bool,
    },
}

impl CompiledIfCondition {
    /// Compiles an [`IfCondition`].
    pub fn compile(cond: &IfCondition) -> Result<Self, RouterError> {
        match cond {
            IfCondition::Truthy { var } => Ok(Self::Truthy(TemplateString::compile(var))),
            IfCondition::Equals { var, value } => Ok(Self::Equals {
                var: TemplateString::compile(var),
                value: TemplateString::compile(value),
            }),
            IfCondition::NotEquals { var, value } => Ok(Self::NotEquals {
                var: TemplateString::compile(var),
                value: TemplateString::compile(value),
            }),
            IfCondition::RegexMatch {
                var,
                pattern,
                case_insensitive,
                negated,
            } => {
                let regex = RegexBuilder::new(pattern)
                    .case_insensitive(*case_insensitive)
                    .size_limit(MAX_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
                    .build()
                    .map_err(|err| RouterError::InvalidRegex {
                        pattern: pattern.clone(),
                        reason: err.to_string(),
                    })?;
                let has_captures = regex.captures_len() > 1;
                Ok(Self::RegexMatch {
                    var: TemplateString::compile(var),
                    regex,
                    negated: *negated,
                    has_captures,
                })
            }
        }
    }

    /// Evaluates the condition against `vars`, populating `$1..$9` if a positive regex matched.
    pub fn evaluate(&self, vars: &mut VarEngine<'_>) -> bool {
        match self {
            Self::Truthy(tpl) => {
                let val = vars.render_string(tpl);
                is_nginx_truthy(&val)
            }
            Self::Equals { var, value } => {
                let lhs = vars.render_string(var);
                if let Some(rhs) = value.as_static() {
                    lhs == rhs
                } else {
                    lhs == vars.render_string(value)
                }
            }
            Self::NotEquals { var, value } => {
                let lhs = vars.render_string(var);
                if let Some(rhs) = value.as_static() {
                    lhs != rhs
                } else {
                    lhs != vars.render_string(value)
                }
            }
            Self::RegexMatch {
                var,
                regex,
                negated,
                has_captures,
            } => {
                let val = vars.render_string(var);
                if *negated {
                    !regex.is_match(&val)
                } else if *has_captures {
                    if let Some(caps) = regex.captures(&val) {
                        let mut extracted = SmallVec::new();
                        for group in 1..caps.len() {
                            let text = caps.get(group).map_or("", |m| m.as_str());
                            extracted.push(text.into());
                        }
                        vars.bag_mut().set_captures(extracted);
                        true
                    } else {
                        false
                    }
                } else {
                    regex.is_match(&val)
                }
            }
        }
    }
}

/// Compiled safe declarative `if (...) { ... }` block.
#[derive(Debug, Clone)]
pub struct CompiledIfBlock {
    /// Compiled predicate condition.
    pub condition: CompiledIfCondition,
    /// Variable assignments executed when condition holds.
    pub set_vars: Box<[(Box<str>, TemplateString)]>,
    /// Rewrite rules executed when condition holds.
    pub rewrites: Box<[CompiledRewriteRule]>,
    /// Optional immediate `return`.
    pub return_directive: Option<CompiledReturn>,
    /// `add_header` directives applied when condition holds.
    pub add_headers: Box<[HeaderTemplate]>,
    /// `proxy_set_header` directives applied when condition holds.
    pub proxy_set_headers: Box<[HeaderTemplate]>,
    /// Optional WAF mode override when condition holds.
    pub waf_mode: Option<WafMode>,
}

impl CompiledIfBlock {
    /// Compiles an [`IfBlockConfig`] (default `merge_slashes = true`).
    pub fn compile(cfg: &IfBlockConfig) -> Result<Self, RouterError> {
        Self::compile_with_options(cfg, true)
    }

    /// Compiles an [`IfBlockConfig`] with explicit `merge_slashes` setting.
    pub fn compile_with_options(
        cfg: &IfBlockConfig,
        merge_slashes: bool,
    ) -> Result<Self, RouterError> {
        let condition = CompiledIfCondition::compile(&cfg.condition)?;
        let set_vars = cfg
            .set_vars
            .iter()
            .map(|(k, v)| (k.as_str().into(), TemplateString::compile(v)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let mut rewrites = Vec::with_capacity(cfg.rewrites.len());
        for rule in &cfg.rewrites {
            rewrites.push(CompiledRewriteRule::compile_with_options(
                rule,
                merge_slashes,
            )?);
        }
        let return_directive = cfg.return_directive.as_ref().map(CompiledReturn::compile);
        let add_headers = compile_header_templates(&cfg.add_headers)?;
        let proxy_set_headers = compile_header_templates(&cfg.proxy_set_headers)?;
        Ok(Self {
            condition,
            set_vars,
            rewrites: rewrites.into_boxed_slice(),
            return_directive,
            add_headers,
            proxy_set_headers,
            waf_mode: cfg.waf_mode,
        })
    }
}

/// Compiled rewrite/policy phase for a `server` or `location` scope.
#[derive(Debug, Clone, Default)]
pub struct CompiledRewritePhase {
    /// `set $var value;` assignments.
    pub set_vars: Box<[(Box<str>, TemplateString)]>,
    /// Ordered `rewrite` rules.
    pub rewrites: Box<[CompiledRewriteRule]>,
    /// Ordered safe `if` blocks.
    pub if_blocks: Box<[CompiledIfBlock]>,
    /// Optional immediate `return`.
    pub return_directive: Option<CompiledReturn>,
}

/// Cumulative result of running a [`CompiledRewritePhase`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RewritePhaseResult {
    /// Immediate short-circuit response (`return` or `rewrite ... redirect/permanent`).
    pub return_action: Option<ReturnAction>,
    /// Post-rewrite URI normalization error (`400 Bad Request`, `NGN-SEC-024`).
    pub invalid_uri: Option<UriNormalizeError>,
    /// `true` if `rewrite ... last;` requested restarting `location` matching.
    pub restart_location_match: bool,
    /// `true` if `rewrite ... break;` (or any rewrite) modified the URI inside the location.
    pub uri_rewritten_by_break: bool,
    /// Dynamic `add_header` templates activated by matching `if` blocks.
    pub extra_add_headers: Vec<HeaderTemplate>,
    /// Dynamic `proxy_set_header` templates activated by matching `if` blocks.
    pub extra_proxy_set_headers: Vec<HeaderTemplate>,
    /// Optional WAF mode override from a matching `if` block.
    pub waf_mode_override: Option<WafMode>,
}

impl CompiledRewritePhase {
    /// Compiles `set`, `rewrite`, `if`, and `return` directives for a scope (default `merge_slashes = true`).
    pub fn compile(
        set_vars: &[(String, String)],
        rewrites: &[RewriteRule],
        if_blocks: &[IfBlockConfig],
        return_directive: Option<&ReturnDirective>,
    ) -> Result<Self, RouterError> {
        Self::compile_with_options(set_vars, rewrites, if_blocks, return_directive, true)
    }

    /// Compiles `set`, `rewrite`, `if`, and `return` directives with explicit `merge_slashes`.
    pub fn compile_with_options(
        set_vars: &[(String, String)],
        rewrites: &[RewriteRule],
        if_blocks: &[IfBlockConfig],
        return_directive: Option<&ReturnDirective>,
        merge_slashes: bool,
    ) -> Result<Self, RouterError> {
        let compiled_sets = set_vars
            .iter()
            .map(|(k, v)| (k.as_str().into(), TemplateString::compile(v)))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let mut compiled_rewrites = Vec::with_capacity(rewrites.len());
        for rule in rewrites {
            compiled_rewrites.push(CompiledRewriteRule::compile_with_options(
                rule,
                merge_slashes,
            )?);
        }

        let mut compiled_ifs = Vec::with_capacity(if_blocks.len());
        for block in if_blocks {
            compiled_ifs.push(CompiledIfBlock::compile_with_options(block, merge_slashes)?);
        }

        Ok(Self {
            set_vars: compiled_sets,
            rewrites: compiled_rewrites.into_boxed_slice(),
            if_blocks: compiled_ifs.into_boxed_slice(),
            return_directive: return_directive.map(CompiledReturn::compile),
        })
    }

    /// Returns `true` if this scope has no `set`, `rewrite`, `if`, or `return` directives.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.set_vars.is_empty()
            && self.rewrites.is_empty()
            && self.if_blocks.is_empty()
            && self.return_directive.is_none()
    }

    /// Returns a zero-allocation static [`ReturnAction`] when this scope consists solely of a
    /// `return <code> [literal];` directive with no variable interpolation.
    #[must_use]
    pub fn simple_static_return(&self) -> Option<ReturnAction> {
        if !self.set_vars.is_empty() || !self.rewrites.is_empty() || !self.if_blocks.is_empty() {
            return None;
        }
        let ret = self.return_directive.as_ref()?;
        let static_val = match &ret.body_or_url {
            None => None,
            Some(tpl) => Some(tpl.as_static()?.to_owned()),
        };
        let is_redirect = matches!(ret.status, 301 | 302 | 303 | 307 | 308);
        Some(ReturnAction {
            status: ret.status,
            location: if is_redirect {
                static_val.as_deref().map(sanitize_redirect_location)
            } else {
                None
            },
            body: if is_redirect { None } else { static_val },
        })
    }

    /// Returns `true` if executing this rewrite phase could read `$http_*`, `$cookie_*`,
    /// `$proxy_add_x_forwarded_for`, or custom variables.
    #[must_use]
    pub fn needs_req_headers(&self) -> bool {
        self.set_vars.iter().any(|(_, t)| t.needs_req_headers())
            || self
                .rewrites
                .iter()
                .any(|r| r.replacement.needs_req_headers())
            || self
                .return_directive
                .as_ref()
                .and_then(|r| r.body_or_url.as_ref())
                .is_some_and(TemplateString::needs_req_headers)
            || !self.if_blocks.is_empty()
    }

    /// Executes `set`, `if`, `rewrite`, and `return` in deterministic order.
    #[must_use]
    pub fn execute(&self, vars: &mut VarEngine<'_>) -> RewritePhaseResult {
        let mut result = RewritePhaseResult::default();

        // 1. Apply `set` assignments.
        for (name, tpl) in &self.set_vars {
            let val = vars.render_string(tpl);
            vars.bag_mut().set_var(name, val);
        }

        // 2. Evaluate safe `if` blocks in declaration order.
        for block in &self.if_blocks {
            if !block.condition.evaluate(vars) {
                continue;
            }
            for (name, tpl) in &block.set_vars {
                let val = vars.render_string(tpl);
                vars.bag_mut().set_var(name, val);
            }
            result
                .extra_add_headers
                .extend(block.add_headers.iter().cloned());
            result
                .extra_proxy_set_headers
                .extend(block.proxy_set_headers.iter().cloned());
            if let Some(mode) = block.waf_mode {
                result.waf_mode_override = Some(mode);
            }
            for rule in &block.rewrites {
                if let Some(outcome) = rule.evaluate(vars) {
                    match outcome {
                        RewriteOutcome::Return(action) => {
                            result.return_action = Some(action);
                            return result;
                        }
                        RewriteOutcome::InvalidUri(err) => {
                            result.invalid_uri = Some(err);
                            return result;
                        }
                        RewriteOutcome::Last { .. } => {
                            result.restart_location_match = true;
                            return result;
                        }
                        RewriteOutcome::Break { .. } => {
                            result.uri_rewritten_by_break = true;
                            return result;
                        }
                        RewriteOutcome::Continue { .. } => {
                            result.uri_rewritten_by_break = true;
                        }
                    }
                }
            }
            if let Some(ref ret) = block.return_directive {
                result.return_action = Some(ret.evaluate(vars));
                return result;
            }
        }

        // 3. Evaluate scope `rewrite` rules.
        for rule in &self.rewrites {
            if let Some(outcome) = rule.evaluate(vars) {
                match outcome {
                    RewriteOutcome::Return(action) => {
                        result.return_action = Some(action);
                        return result;
                    }
                    RewriteOutcome::InvalidUri(err) => {
                        result.invalid_uri = Some(err);
                        return result;
                    }
                    RewriteOutcome::Last { .. } => {
                        result.restart_location_match = true;
                        return result;
                    }
                    RewriteOutcome::Break { .. } => {
                        result.uri_rewritten_by_break = true;
                        return result;
                    }
                    RewriteOutcome::Continue { .. } => {
                        result.uri_rewritten_by_break = true;
                    }
                }
            }
        }

        // 4. Evaluate scope `return` directive.
        if let Some(ref ret) = self.return_directive {
            result.return_action = Some(ret.evaluate(vars));
        }

        result
    }
}

/// Nginx variable truthiness: `""` and `"0"` are false; every other string is true.
#[must_use]
pub fn is_nginx_truthy(val: &str) -> bool {
    !val.is_empty() && val != "0"
}

fn merge_rewrite_args(
    rendered: &str,
    original_args: &str,
    drop_original_args: bool,
) -> (String, String) {
    match rendered.split_once('?') {
        Some((path, added_args)) => {
            if drop_original_args || original_args.is_empty() {
                (path.to_owned(), added_args.to_owned())
            } else if added_args.is_empty() {
                (path.to_owned(), original_args.to_owned())
            } else {
                (path.to_owned(), format!("{added_args}&{original_args}"))
            }
        }
        None => {
            if drop_original_args {
                (rendered.to_owned(), String::new())
            } else {
                (rendered.to_owned(), original_args.to_owned())
            }
        }
    }
}

fn format_uri_with_args(uri: &str, args: &str) -> String {
    if args.is_empty() {
        uri.to_owned()
    } else {
        format!("{uri}?{args}")
    }
}
