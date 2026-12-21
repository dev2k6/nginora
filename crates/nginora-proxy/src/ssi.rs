//! Pure-Rust Server-Side Includes (`ssi`, `ssi_types`, `ssi_silent_errors`) engine.
//!
//! Design invariants:
//! - `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`/unchecked indexing.
//! - Linear-time single-pass `<!--# ... -->` scanner (`O(n)`); regex conditions use Rust's
//!   guaranteed linear-time `regex::Regex`.
//! - Async disk reads (`include file="..."` / `include virtual="..."`) run exclusively inside
//!   `tokio::task::spawn_blocking` with strict canonical `doc_root` confinement, depth bound
//!   ([`MAX_SSI_DEPTH`]), and output size cap ([`MAX_SSI_OUTPUT_BYTES`]).
//! - Synchronous [`process_ssi_memory`] performs zero filesystem I/O for proxied responses.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;

use regex::RegexBuilder;

/// Maximum nested `<!--#include ... -->` recursion depth.
pub const MAX_SSI_DEPTH: usize = 8;

/// Maximum total `<!--#include ... -->` directives expanded across an entire SSI document tree (`NGN-AUDIT-021`).
pub const MAX_SSI_TOTAL_INCLUDES: usize = 32;

/// Maximum rendered SSI document size in bytes (`4 MiB`).
pub const MAX_SSI_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum compiled NFA/DFA size for SSI `#if` regex patterns (`NGN-AUDIT-021`).
const MAX_SSI_REGEX_SIZE_BYTES: usize = 65_536;

const DEFAULT_ERRMSG: &str = "[an error occurred while processing this directive]";

/// Returns `true` if `content_type` (ignoring `; charset=...` parameters) matches `ssi_types`.
#[must_use]
pub fn ssi_matches_content_type(content_type: &str, types: &[String]) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim();
    types
        .iter()
        .any(|t| t == "*" || t.trim().eq_ignore_ascii_case(mime))
}

#[derive(Debug, Clone, Copy)]
struct CondFrame {
    parent_active: bool,
    self_active: bool,
    branch_taken: bool,
}

fn stack_active(stack: &[CondFrame]) -> bool {
    stack.last().is_none_or(|f| f.self_active)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SsiEncoding {
    Entity,
    Url,
    None,
}

#[derive(Debug, Clone)]
struct SsiEvalContext {
    local_vars: HashMap<String, String>,
    cond_stack: Vec<CondFrame>,
    errmsg: String,
    out: String,
    silent_errors: bool,
}

impl SsiEvalContext {
    fn new(capacity: usize, silent_errors: bool) -> Self {
        Self {
            local_vars: HashMap::new(),
            cond_stack: Vec::new(),
            errmsg: DEFAULT_ERRMSG.to_owned(),
            out: String::with_capacity(capacity.min(MAX_SSI_OUTPUT_BYTES)),
            silent_errors,
        }
    }
}

/// Evaluates SSI directives on an in-memory buffer (`echo`, `set`, `if`/`elif`/`else`/`endif`,
/// `config`). Disk `include` directives emit `errmsg` (or empty when `silent_errors == true`).
pub fn process_ssi_memory<F>(input: &str, silent_errors: bool, resolve_var: &F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut ssi_ctx = SsiEvalContext::new(input.len(), silent_errors);
    let mut pos = 0_usize;

    while let Some(rel_start) = input.get(pos..).and_then(|s| s.find("<!--#")) {
        let start = pos + rel_start;
        if let Some(plain) = input.get(pos..start)
            && stack_active(&ssi_ctx.cond_stack)
        {
            push_capped(&mut ssi_ctx.out, plain);
        }
        let body_start = start + "<!--#".len();
        let Some(rel_end) = input.get(body_start..).and_then(|s| s.find("-->")) else {
            if stack_active(&ssi_ctx.cond_stack)
                && let Some(rest) = input.get(start..)
            {
                push_capped(&mut ssi_ctx.out, rest);
            }
            pos = input.len();
            break;
        };
        let end = body_start + rel_end;
        let directive = input.get(body_start..end).unwrap_or("").trim();
        pos = end + "-->".len();

        let (cmd, rest_args) = split_command(directive);
        if handle_control_cmd(cmd, rest_args, &mut ssi_ctx, resolve_var) {
            continue;
        }
        if !stack_active(&ssi_ctx.cond_stack) {
            continue;
        }
        match cmd {
            "config" => {
                if let Some(new_err) = extract_attr(rest_args, "errmsg") {
                    ssi_ctx.errmsg = new_err;
                }
            }
            "set" => {
                if let (Some(name), Some(val)) = (
                    extract_attr(rest_args, "var"),
                    extract_attr(rest_args, "value"),
                ) {
                    let expanded = expand_inline_vars(&val, &ssi_ctx.local_vars, resolve_var);
                    ssi_ctx.local_vars.insert(name, expanded);
                } else {
                    emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
                }
            }
            "echo" => {
                emit_echo(rest_args, &mut ssi_ctx, resolve_var);
            }
            _ => {
                emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
            }
        }
        if ssi_ctx.out.len() >= MAX_SSI_OUTPUT_BYTES {
            break;
        }
    }

    if pos < input.len()
        && stack_active(&ssi_ctx.cond_stack)
        && let Some(tail) = input.get(pos..)
    {
        push_capped(&mut ssi_ctx.out, tail);
    }
    ssi_ctx.out
}

/// Evaluates SSI directives asynchronously on a static HTML/text document rooted at `doc_root`,
/// loading `<!--#include file="..." -->` and `<!--#include virtual="..." -->` off-thread inside
/// `tokio::task::spawn_blocking`.
pub fn process_ssi_async<'a, F>(
    input: &'a str,
    doc_root: &'a Path,
    current_dir: &'a Path,
    silent_errors: bool,
    resolve_var: &'a F,
) -> Pin<Box<dyn Future<Output = String> + Send + 'a>>
where
    F: Fn(&str) -> Option<String> + Send + Sync,
{
    Box::pin(async move {
        let allow_all = |_: &str| true;
        process_ssi_async_hardened(
            input,
            doc_root,
            current_dir,
            silent_errors,
            false,
            &allow_all,
            resolve_var,
        )
        .await
    })
}

/// Evaluates SSI directives asynchronously with hardened tree-wide include budget
/// ([`MAX_SSI_TOTAL_INCLUDES`]), canonical include-cycle detection, `disable_symlinks` enforcement,
/// and `allow_virtual_uri` subrequest/location authorization (`NGN-AUDIT-021`).
pub fn process_ssi_async_hardened<'a, F, V>(
    input: &'a str,
    doc_root: &'a Path,
    current_dir: &'a Path,
    silent_errors: bool,
    disable_symlinks: bool,
    allow_virtual_uri: &'a V,
    resolve_var: &'a F,
) -> Pin<Box<dyn Future<Output = String> + Send + 'a>>
where
    F: Fn(&str) -> Option<String> + Send + Sync,
    V: Fn(&str) -> bool + Send + Sync,
{
    Box::pin(async move {
        let mut state = SsiIncludeGuardState {
            total_includes: 0,
            active_paths: BTreeSet::new(),
        };
        let params = SsiHardenedParams {
            doc_root,
            disable_symlinks,
            allow_virtual_uri,
            resolve_var,
        };
        process_ssi_depth_inner(
            input.to_owned(),
            &params,
            current_dir.to_path_buf(),
            silent_errors,
            DEFAULT_ERRMSG,
            0,
            &mut state,
        )
        .await
    })
}

struct SsiIncludeGuardState {
    total_includes: usize,
    active_paths: BTreeSet<PathBuf>,
}

struct SsiHardenedParams<'a, F, V> {
    doc_root: &'a Path,
    disable_symlinks: bool,
    allow_virtual_uri: &'a V,
    resolve_var: &'a F,
}

async fn process_ssi_depth_inner<'a, F, V>(
    input: String,
    params: &SsiHardenedParams<'a, F, V>,
    current_dir: PathBuf,
    silent_errors: bool,
    inherited_errmsg: &str,
    depth: usize,
    guard_state: &mut SsiIncludeGuardState,
) -> String
where
    F: Fn(&str) -> Option<String> + Send + Sync,
    V: Fn(&str) -> bool + Send + Sync,
{
    let mut ssi_ctx = SsiEvalContext::new(input.len(), silent_errors);
    ssi_ctx.errmsg = inherited_errmsg.to_owned();
    let mut pos = 0_usize;

    while let Some(rel_start) = input.get(pos..).and_then(|s| s.find("<!--#")) {
        let start = pos + rel_start;
        if let Some(plain) = input.get(pos..start)
            && stack_active(&ssi_ctx.cond_stack)
        {
            push_capped(&mut ssi_ctx.out, plain);
        }
        let body_start = start + "<!--#".len();
        let Some(rel_end) = input.get(body_start..).and_then(|s| s.find("-->")) else {
            if stack_active(&ssi_ctx.cond_stack)
                && let Some(rest) = input.get(start..)
            {
                push_capped(&mut ssi_ctx.out, rest);
            }
            pos = input.len();
            break;
        };
        let end = body_start + rel_end;
        let directive = input.get(body_start..end).unwrap_or("").trim();
        pos = end + "-->".len();

        let (cmd, rest_args) = split_command(directive);
        if handle_control_cmd(cmd, rest_args, &mut ssi_ctx, params.resolve_var) {
            continue;
        }
        if !stack_active(&ssi_ctx.cond_stack) {
            continue;
        }

        match cmd {
            "config" => {
                if let Some(new_err) = extract_attr(rest_args, "errmsg") {
                    ssi_ctx.errmsg = new_err;
                }
            }
            "set" => {
                if let (Some(name), Some(val)) = (
                    extract_attr(rest_args, "var"),
                    extract_attr(rest_args, "value"),
                ) {
                    let expanded =
                        expand_inline_vars(&val, &ssi_ctx.local_vars, params.resolve_var);
                    ssi_ctx.local_vars.insert(name, expanded);
                } else {
                    emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
                }
            }
            "echo" => {
                emit_echo(rest_args, &mut ssi_ctx, params.resolve_var);
            }
            "include" => {
                if depth >= MAX_SSI_DEPTH || guard_state.total_includes >= MAX_SSI_TOTAL_INCLUDES {
                    emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
                } else if let Some((target_path, child_dir, included)) = load_include_target(
                    rest_args,
                    params.doc_root,
                    &current_dir,
                    params.disable_symlinks,
                    params.allow_virtual_uri,
                )
                .await
                {
                    if guard_state.active_paths.contains(&target_path) {
                        emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
                    } else {
                        guard_state.total_includes = guard_state.total_includes.saturating_add(1);
                        guard_state.active_paths.insert(target_path.clone());
                        let rendered = Box::pin(process_ssi_depth_inner(
                            included,
                            params,
                            child_dir,
                            ssi_ctx.silent_errors,
                            &ssi_ctx.errmsg,
                            depth.saturating_add(1),
                            guard_state,
                        ))
                        .await;
                        guard_state.active_paths.remove(&target_path);
                        push_capped(&mut ssi_ctx.out, &rendered);
                    }
                } else {
                    emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
                }
            }
            _ => {
                emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
            }
        }
        if ssi_ctx.out.len() >= MAX_SSI_OUTPUT_BYTES {
            break;
        }
    }

    if pos < input.len()
        && stack_active(&ssi_ctx.cond_stack)
        && let Some(tail) = input.get(pos..)
    {
        push_capped(&mut ssi_ctx.out, tail);
    }
    ssi_ctx.out
}

async fn load_include_target<V>(
    args: &str,
    doc_root: &Path,
    current_dir: &Path,
    disable_symlinks: bool,
    allow_virtual_uri: &V,
) -> Option<(PathBuf, PathBuf, String)>
where
    V: Fn(&str) -> bool + Send + Sync,
{
    let (base_dir, raw_rel) = if let Some(virt) = extract_attr(args, "virtual") {
        let path_part = virt.split(['?', '#']).next().unwrap_or(&virt);
        let uri_check = if path_part.starts_with('/') {
            path_part.to_owned()
        } else {
            format!("/{path_part}")
        };
        if !allow_virtual_uri(&uri_check) || crate::htaccess::is_hidden_ht_path(&uri_check) {
            return None;
        }
        let rel = path_part.trim_start_matches('/');
        (doc_root.to_path_buf(), rel.to_owned())
    } else {
        let file = extract_attr(args, "file")?;
        (current_dir.to_path_buf(), file)
    };

    if raw_rel.is_empty() || raw_rel.contains('\0') {
        return None;
    }

    let doc_root_owned = doc_root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if disable_symlinks {
            let root_lstat = std::fs::symlink_metadata(&doc_root_owned).ok()?;
            if root_lstat.file_type().is_symlink() {
                return None;
            }
        }
        let canon_root = std::fs::canonicalize(&doc_root_owned).ok()?;
        let mut candidate = base_dir;
        for comp in Path::new(&raw_rel).components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.to_ascii_lowercase().starts_with(".ht") {
                        return None;
                    }
                    candidate.push(seg);
                    if disable_symlinks {
                        let lstat = std::fs::symlink_metadata(&candidate).ok()?;
                        if lstat.file_type().is_symlink() {
                            return None;
                        }
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        let canon_target = std::fs::canonicalize(&candidate).ok()?;
        if !canon_target.starts_with(&canon_root) || !canon_target.is_file() {
            return None;
        }
        if canon_target
            .file_name()
            .is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().starts_with(".ht"))
        {
            return None;
        }
        let meta = std::fs::metadata(&canon_target).ok()?;
        if usize::try_from(meta.len()).ok()? > MAX_SSI_OUTPUT_BYTES {
            return None;
        }
        let bytes = read_ssi_file_verified(&canon_target, &meta).ok()?;
        let text = String::from_utf8(bytes).ok()?;
        let parent_dir = canon_target.parent().unwrap_or(&canon_root).to_path_buf();
        Some((canon_target, parent_dir, text))
    })
    .await
    .ok()
    .flatten()
}

fn read_ssi_file_verified(path: &Path, expected: &std::fs::Metadata) -> std::io::Result<Vec<u8>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != expected.dev() || opened.ino() != expected.ino() {
            return Err(std::io::Error::other(
                "SSI include changed after containment validation",
            ));
        }
    }
    #[cfg(not(unix))]
    if opened.len() != expected.len() || opened.modified().ok() != expected.modified().ok() {
        return Err(std::io::Error::other(
            "SSI include changed after containment validation",
        ));
    }
    if !opened.is_file() || opened.len() > MAX_SSI_OUTPUT_BYTES as u64 {
        return Err(std::io::Error::other("SSI include exceeds its size limit"));
    }
    let mut bytes =
        Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(MAX_SSI_OUTPUT_BYTES));
    let mut limited = std::io::Read::take(&mut file, MAX_SSI_OUTPUT_BYTES as u64 + 1);
    std::io::Read::read_to_end(&mut limited, &mut bytes)?;
    if bytes.len() > MAX_SSI_OUTPUT_BYTES {
        return Err(std::io::Error::other(
            "SSI include grew beyond its size limit",
        ));
    }
    Ok(bytes)
}

fn handle_control_cmd<F>(
    cmd: &str,
    args: &str,
    ssi_ctx: &mut SsiEvalContext,
    resolve_var: &F,
) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    match cmd {
        "if" => {
            let parent_active = stack_active(&ssi_ctx.cond_stack);
            let cond = if parent_active {
                let Some(expr) = extract_attr(args, "expr") else {
                    emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
                    ssi_ctx.cond_stack.push(CondFrame {
                        parent_active,
                        self_active: false,
                        branch_taken: true,
                    });
                    return true;
                };
                eval_ssi_expr(&expr, &ssi_ctx.local_vars, resolve_var)
            } else {
                false
            };
            ssi_ctx.cond_stack.push(CondFrame {
                parent_active,
                self_active: parent_active && cond,
                branch_taken: cond,
            });
            true
        }
        "elif" => {
            if let Some(top) = ssi_ctx.cond_stack.last_mut() {
                if !top.parent_active || top.branch_taken {
                    top.self_active = false;
                } else if let Some(expr) = extract_attr(args, "expr") {
                    let cond = eval_ssi_expr(&expr, &ssi_ctx.local_vars, resolve_var);
                    top.self_active = cond;
                    if cond {
                        top.branch_taken = true;
                    }
                } else {
                    top.self_active = false;
                    emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
                }
            } else {
                emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
            }
            true
        }
        "else" => {
            if let Some(top) = ssi_ctx.cond_stack.last_mut() {
                if top.parent_active && !top.branch_taken {
                    top.self_active = true;
                    top.branch_taken = true;
                } else {
                    top.self_active = false;
                }
            } else {
                emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
            }
            true
        }
        "endif" => {
            if ssi_ctx.cond_stack.pop().is_none() {
                emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
            }
            true
        }
        _ => false,
    }
}

fn emit_echo<F>(args: &str, ssi_ctx: &mut SsiEvalContext, resolve_var: &F)
where
    F: Fn(&str) -> Option<String>,
{
    let Some(var_name) = extract_attr(args, "var") else {
        emit_ssi_error(&mut ssi_ctx.out, ssi_ctx.silent_errors, &ssi_ctx.errmsg);
        return;
    };
    let encoding = match extract_attr(args, "encoding")
        .unwrap_or_else(|| "entity".to_owned())
        .to_ascii_lowercase()
        .as_str()
    {
        "none" => SsiEncoding::None,
        "url" => SsiEncoding::Url,
        _ => SsiEncoding::Entity,
    };
    let default_val = extract_attr(args, "default").unwrap_or_else(|| "none".to_owned());
    let val = lookup_ssi_var(&var_name, &ssi_ctx.local_vars, resolve_var).unwrap_or(default_val);
    let encoded = match encoding {
        SsiEncoding::None => val,
        SsiEncoding::Entity => escape_html_entities(&val),
        SsiEncoding::Url => percent_encode_url(&val),
    };
    push_capped(&mut ssi_ctx.out, &encoded);
}

fn eval_ssi_expr<F>(expr: &str, local_vars: &HashMap<String, String>, resolve_var: &F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = expr.trim();
    if let Some(inner) = trimmed.strip_prefix('!') {
        return !eval_ssi_expr(inner, local_vars, resolve_var);
    }

    for (op, negate) in [("!=", true), ("=~", false), ("==", false), ("=", false)] {
        if let Some((lhs_raw, rhs_raw)) = trimmed.split_once(op) {
            let lhs = resolve_operand(lhs_raw.trim(), local_vars, resolve_var);
            let rhs_trim = rhs_raw.trim();
            if rhs_trim.starts_with('/') && rhs_trim.ends_with('/') && rhs_trim.len() >= 2 {
                let pat = rhs_trim.get(1..rhs_trim.len() - 1).unwrap_or("");
                let matched = RegexBuilder::new(pat)
                    .size_limit(MAX_SSI_REGEX_SIZE_BYTES)
                    .dfa_size_limit(MAX_SSI_REGEX_SIZE_BYTES)
                    .build()
                    .is_ok_and(|re| re.is_match(&lhs));
                return if negate { !matched } else { matched };
            }
            let rhs = unquote_token(rhs_trim);
            let rhs_expanded = expand_inline_vars(&rhs, local_vars, resolve_var);
            let eq = lhs == rhs_expanded;
            return if negate { !eq } else { eq };
        }
    }

    let val = resolve_operand(trimmed, local_vars, resolve_var);
    !val.is_empty()
}

fn resolve_operand<F>(tok: &str, local_vars: &HashMap<String, String>, resolve_var: &F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let unq = unquote_token(tok);
    if let Some(name) = unq.strip_prefix('$') {
        let clean = name.trim_matches(|c| c == '{' || c == '}');
        lookup_ssi_var(clean, local_vars, resolve_var).unwrap_or_default()
    } else if tok.starts_with('$') {
        let clean = tok
            .trim_start_matches('$')
            .trim_matches(|c| c == '{' || c == '}');
        lookup_ssi_var(clean, local_vars, resolve_var).unwrap_or_default()
    } else {
        unq
    }
}

fn lookup_ssi_var<F>(
    name: &str,
    local_vars: &HashMap<String, String>,
    resolve_var: &F,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(v) = local_vars.get(name) {
        return Some(v.clone());
    }
    let clean = name.trim_start_matches('$');
    resolve_var(clean).or_else(|| resolve_var(&clean.to_ascii_lowercase()))
}

fn expand_inline_vars<F>(
    input: &str,
    local_vars: &HashMap<String, String>,
    resolve_var: &F,
) -> String
where
    F: Fn(&str) -> Option<String>,
{
    if !input.contains('$') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'{')
                && let Some(rel_close) = input.get(i + 2..).and_then(|s| s.find('}'))
            {
                let name = input.get(i + 2..i + 2 + rel_close).unwrap_or("");
                if let Some(v) = lookup_ssi_var(name, local_vars, resolve_var) {
                    out.push_str(&v);
                }
                i = i + 3 + rel_close;
                continue;
            }
            let mut end = i + 1;
            while end < bytes.len() {
                let c = bytes.get(end).copied().unwrap_or(0);
                if c.is_ascii_alphanumeric() || c == b'_' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end > i + 1 {
                let name = input.get(i + 1..end).unwrap_or("");
                if let Some(v) = lookup_ssi_var(name, local_vars, resolve_var) {
                    out.push_str(&v);
                }
                i = end;
                continue;
            }
        }
        if let Some(ch_str) = input.get(i..)
            && let Some(ch) = ch_str.chars().next()
        {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn split_command(directive: &str) -> (&str, &str) {
    let mut end = 0_usize;
    for (idx, ch) in directive.char_indices() {
        if ch.is_ascii_whitespace() {
            end = idx;
            break;
        }
        end = idx + ch.len_utf8();
    }
    let cmd = directive.get(..end).unwrap_or("").trim();
    let rest = directive.get(end..).unwrap_or("").trim();
    (cmd, rest)
}

fn extract_attr(args: &str, wanted_key: &str) -> Option<String> {
    let bytes = args.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes.get(i).is_some_and(u8::is_ascii_whitespace)
            && bytes.get(i) != Some(&b'=')
        {
            i += 1;
        }
        let key = args.get(key_start..i).unwrap_or("");
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        let Some(&quote_or_ch) = bytes.get(i) else {
            break;
        };
        let val = if quote_or_ch == b'"' || quote_or_ch == b'\'' {
            let q = quote_or_ch;
            i += 1;
            let mut parsed = String::new();
            while i < bytes.len() {
                let c = bytes.get(i).copied().unwrap_or(0);
                if c == b'\\'
                    && i + 1 < bytes.len()
                    && let Some(next_str) = args.get(i + 1..)
                    && let Some(ch) = next_str.chars().next()
                {
                    parsed.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if c == q {
                    i += 1;
                    break;
                }
                if let Some(ch_str) = args.get(i..)
                    && let Some(ch) = ch_str.chars().next()
                {
                    parsed.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            parsed
        } else {
            let vstart = i;
            while i < bytes.len() && !bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            args.get(vstart..i).unwrap_or("").to_owned()
        };
        if key.eq_ignore_ascii_case(wanted_key) {
            return Some(val);
        }
    }
    None
}

fn unquote_token(s: &str) -> String {
    let t = s.trim();
    if ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
        && t.len() >= 2
    {
        return t.get(1..t.len() - 1).unwrap_or("").to_owned();
    }
    t.to_owned()
}

fn escape_html_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn percent_encode_url(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn emit_ssi_error(out: &mut String, silent_errors: bool, errmsg: &str) {
    if !silent_errors {
        let escaped = escape_html_entities(errmsg);
        push_capped(out, &escaped);
    }
}

fn push_capped(out: &mut String, chunk: &str) {
    if out.len() >= MAX_SSI_OUTPUT_BYTES {
        return;
    }
    let avail = MAX_SSI_OUTPUT_BYTES.saturating_sub(out.len());
    if chunk.len() <= avail {
        out.push_str(chunk);
        return;
    }
    let mut take = avail;
    while take > 0 && !chunk.is_char_boundary(take) {
        take -= 1;
    }
    if let Some(prefix) = chunk.get(..take) {
        out.push_str(prefix);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let p = std::env::temp_dir().join(format!(
                "nginora_ssi_test_{}_{}",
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

    #[cfg(unix)]
    #[test]
    fn ssi_include_open_rejects_replaced_symlink() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let path = dir.path().join("include.html");
        let outside = dir.path().join("outside.html");
        fs::write(&path, b"safe")?;
        fs::write(&outside, b"secret")?;
        let expected = fs::metadata(&path)?;
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink(&outside, &path)?;
        assert!(read_ssi_file_verified(&path, &expected).is_err());
        Ok(())
    }

    #[test]
    fn memory_ssi_set_echo_encoding_and_conditionals() {
        let html = r#"<!--#set var="user" value="<Alice&Bob>" --><!--#if expr="$user = /Alice/" -->hi <!--#echo var="user" encoding="entity" -->|<!--#echo var="user" encoding="url" -->|<!--#echo var="missing" default="guest" --><!--#else -->nope<!--#endif -->"#;
        let out = process_ssi_memory(html, false, &|name| {
            (name == "request_uri").then(|| "/page".to_owned())
        });
        assert_eq!(out, "hi &lt;Alice&amp;Bob&gt;|%3CAlice%26Bob%3E|guest");
    }

    #[test]
    fn memory_ssi_elif_else_and_silent_errors() {
        let tpl = r#"<!--#config errmsg="ERR" --><!--#if expr="$role = admin" -->A<!--#elif expr="$role = user" -->U<!--#else -->G<!--#endif --><!--#unknown arg="1" -->"#;
        let out_visible = process_ssi_memory(tpl, false, &|name| {
            (name == "role").then(|| "user".to_owned())
        });
        assert_eq!(out_visible, "UERR");

        let out_silent = process_ssi_memory(tpl, true, &|_| None);
        assert_eq!(out_silent, "G");
    }

    #[tokio::test]
    async fn async_ssi_includes_and_rejects_traversal() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let root = dir.path();
        fs::create_dir_all(root.join("partials"))?;
        fs::write(
            root.join("partials/header.html"),
            "<h1><!--#echo var=\"title\" default=\"Nginora\" --></h1>",
        )?;
        fs::write(root.join(".htaccess"), "Deny from all\n")?;

        let index = "<!--#include virtual=\"/partials/header.html\" -->|<!--#include file=\"../etc/passwd\" -->|<!--#include virtual=\"/.htaccess\" -->";
        let rendered = process_ssi_async(index, root, root, false, &|name| {
            (name == "title").then(|| "Home".to_owned())
        })
        .await;

        assert_eq!(
            rendered,
            format!("<h1>Home</h1>|{DEFAULT_ERRMSG}|{DEFAULT_ERRMSG}")
        );
        Ok(())
    }

    #[test]
    fn content_type_matching_handles_charset_and_wildcard() {
        let types = vec!["text/html".to_owned()];
        assert!(ssi_matches_content_type("text/html; charset=utf-8", &types));
        assert!(!ssi_matches_content_type("application/json", &types));
        assert!(ssi_matches_content_type(
            "application/xhtml+xml",
            &["*".to_owned()]
        ));
    }
}
