//! Pure-Rust WebDAV core (`dav_methods`, `create_full_put_path`, `dav_access`):
//! `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`.
//!
//! Design & security invariants:
//! - `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`/unchecked indexing.
//! - All blocking filesystem operations run inside `tokio::task::spawn_blocking`.
//! - Strict canonical `doc_root` containment prevents directory traversal and symlink escapes.
//! - Atomic temp-file write + rename for `PUT` with configured `dav_access` Unix permissions.

use std::borrow::Cow;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderValue, Method};
use nginora_config::{
    CompressionExtConfig, DavConfig, DavMethod, DisableSymlinks, StaticFileConfig,
};
use nginora_router::normalize_path;
use pingora_error::{ErrorType, OrErr, Result as PingoraResult};
use pingora_proxy::Session;

use crate::htaccess::is_hidden_ht_path;
use crate::response::{CompiledResponsePolicy, LocalResponseWriter};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maps an HTTP request [`Method`] to an enabled [`DavMethod`] if configured in `dav_methods`.
#[must_use]
pub fn method_allowed(method: &Method, dav: &DavConfig) -> Option<DavMethod> {
    if dav.methods.is_empty() {
        return None;
    }
    let candidate = match method.as_str() {
        "PUT" => DavMethod::Put,
        "DELETE" => DavMethod::Delete,
        "MKCOL" => DavMethod::Mkcol,
        "COPY" => DavMethod::Copy,
        "MOVE" => DavMethod::Move,
        _ => return None,
    };
    dav.methods.contains(&candidate).then_some(candidate)
}

/// Request context parameters for [`handle_dav_request`].
#[derive(Debug, Clone)]
pub struct DavServeParams<'a> {
    pub normalized_uri: &'a str,
    pub location_prefix: &'a str,
    pub static_cfg: &'a StaticFileConfig,
    pub dav_cfg: &'a DavConfig,
    pub htaccess_enabled: bool,
    pub max_body_size: u64,
    pub policy: &'a CompiledResponsePolicy,
    pub comp_ext: &'a CompressionExtConfig,
}

#[derive(Debug)]
struct ResolvedDavPath {
    canon_root: PathBuf,
    target_path: PathBuf,
}

/// Executes an enabled WebDAV method (`PUT`/`DELETE`/`MKCOL`/`COPY`/`MOVE`) and writes the
/// resulting HTTP response through [`LocalResponseWriter`].
pub async fn handle_dav_request<'a, F>(
    session: &mut Session,
    method: DavMethod,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let Some(base_dir_str) = params
        .static_cfg
        .alias
        .as_deref()
        .or(params.static_cfg.root.as_deref())
    else {
        let sent = LocalResponseWriter::write_sanitized_error(
            session,
            404,
            false,
            params.policy,
            resolve_var,
        )
        .await?;
        return Ok((404, sent));
    };
    let is_alias = params.static_cfg.alias.is_some();

    if is_hidden_ht_path(params.normalized_uri) {
        let sent = LocalResponseWriter::write_sanitized_error(
            session,
            403,
            false,
            params.policy,
            resolve_var,
        )
        .await?;
        return Ok((403, sent));
    }

    match method {
        DavMethod::Put => handle_put(session, base_dir_str, is_alias, params, resolve_var).await,
        DavMethod::Delete => {
            handle_delete(session, base_dir_str, is_alias, params, resolve_var).await
        }
        DavMethod::Mkcol => {
            handle_mkcol(session, base_dir_str, is_alias, params, resolve_var).await
        }
        DavMethod::Copy | DavMethod::Move => {
            handle_copy_or_move(
                session,
                method == DavMethod::Move,
                base_dir_str,
                is_alias,
                params,
                resolve_var,
            )
            .await
        }
    }
}

struct PreparedDavPut {
    file: std::fs::File,
    parent_fd: std::fs::File,
    tmp_name: std::ffi::OsString,
    target_name: std::ffi::OsString,
    existed: bool,
}

fn cleanup_tmp_file_sync(parent_fd: &std::fs::File, name: &std::ffi::OsStr) {
    let _ = rustix::fs::unlinkat(parent_fd, name, rustix::fs::AtFlags::empty());
}

async fn cleanup_tmp_file(parent_fd: &std::fs::File, name: &std::ffi::OsStr) {
    let (Ok(parent_fd), name) = (parent_fd.try_clone(), name.to_owned()) else {
        return;
    };
    let _ = tokio::task::spawn_blocking(move || cleanup_tmp_file_sync(&parent_fd, &name)).await;
}

fn prepare_put_file_sync(
    base_dir_str: &str,
    is_alias: bool,
    normalized_uri: &str,
    location_prefix: &str,
    disable_symlinks: &DisableSymlinks,
    create_full: bool,
    access_mode: u32,
) -> Result<PreparedDavPut, u16> {
    let resolved = resolve_dav_target_with_policy(
        base_dir_str,
        is_alias,
        normalized_uri,
        location_prefix,
        disable_symlinks,
    )?;
    if resolved.target_path == resolved.canon_root {
        return Err(409);
    }
    if let Ok(meta) = std::fs::symlink_metadata(&resolved.target_path) {
        if meta.file_type().is_symlink() {
            return Err(403);
        }
        if meta.is_dir() {
            return Err(409);
        }
    }
    let Some(parent) = resolved.target_path.parent() else {
        return Err(403);
    };
    let target_name = resolved.target_path.file_name().ok_or(403_u16)?.to_owned();
    ensure_parent_dir_sync(parent, &resolved.canon_root, disable_symlinks, create_full)?;

    let existed = std::fs::symlink_metadata(&resolved.target_path).is_ok();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = resolved
        .target_path
        .file_name()
        .map_or_else(|| "upload".to_owned(), |n| n.to_string_lossy().into_owned());
    let tmp_name = std::ffi::OsString::from(format!(
        ".nginora-dav-{}-{}-{seq}.tmp",
        file_name,
        std::process::id()
    ));

    let canonical_parent = std::fs::canonicalize(parent).map_err(|_| 403_u16)?;
    if !canonical_parent.starts_with(&resolved.canon_root) {
        return Err(403);
    }
    let parent_meta = std::fs::metadata(&canonical_parent).map_err(|_| 403_u16)?;
    if !parent_meta.is_dir() {
        return Err(403);
    }
    let parent_fd = std::fs::File::open(&canonical_parent).map_err(|_| 403_u16)?;
    let opened_parent_meta = parent_fd.metadata().map_err(|_| 403_u16)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if parent_meta.dev() != opened_parent_meta.dev()
            || parent_meta.ino() != opened_parent_meta.ino()
        {
            return Err(403);
        }
    }

    #[cfg(unix)]
    let open_flags = rustix::fs::OFlags::WRONLY
        | rustix::fs::OFlags::CREATE
        | rustix::fs::OFlags::EXCL
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    #[cfg(not(unix))]
    let open_flags = rustix::fs::OFlags::WRONLY
        | rustix::fs::OFlags::CREATE
        | rustix::fs::OFlags::EXCL
        | rustix::fs::OFlags::CLOEXEC;
    let fd = rustix::fs::openat(
        &parent_fd,
        &tmp_name,
        open_flags,
        rustix::fs::Mode::from_raw_mode((access_mode & 0o7777) as _),
    )
    .map_err(|_| 500_u16)?;
    let file = std::fs::File::from(fd);
    Ok(PreparedDavPut {
        file,
        parent_fd,
        tmp_name,
        target_name,
        existed,
    })
}

async fn handle_put<'a, F>(
    session: &mut Session,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    if params.normalized_uri.ends_with('/') {
        return emit_dav_error(session, 409, params, resolve_var).await;
    }

    let base_owned = base_dir_str.to_owned();
    let uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();
    let disable_symlinks = params.static_cfg.disable_symlinks.clone();
    let create_full = params.dav_cfg.create_full_put_path;
    let access_mode = params.dav_cfg.access_mode;

    let prepared = tokio::task::spawn_blocking(move || {
        prepare_put_file_sync(
            &base_owned,
            is_alias,
            &uri_owned,
            &prefix_owned,
            &disable_symlinks,
            create_full,
            access_mode,
        )
    })
    .await
    .or_err(
        ErrorType::InternalError,
        "WebDAV PUT prepare blocking task failed",
    )?;

    let PreparedDavPut {
        mut file,
        parent_fd,
        tmp_name,
        target_name,
        existed,
    } = match prepared {
        Ok(p) => p,
        Err(code) => return emit_dav_error(session, code, params, resolve_var).await,
    };

    let mut written_bytes = 0_u64;
    if let Some(buffered) = session.as_downstream().get_retry_buffer() {
        if params.max_body_size > 0 && (buffered.len() as u64) > params.max_body_size {
            drop(file);
            cleanup_tmp_file(&parent_fd, &tmp_name).await;
            return emit_dav_error(session, 413, params, resolve_var).await;
        }
        let tmp_del_fd = parent_fd.try_clone().or_err(
            ErrorType::InternalError,
            "failed to clone WebDAV PUT parent directory handle",
        )?;
        let tmp_del_name = tmp_name.clone();
        let write_res = tokio::task::spawn_blocking(move || {
            let res = file.write_all(&buffered);
            if res.is_err() {
                drop(file);
                cleanup_tmp_file_sync(&tmp_del_fd, &tmp_del_name);
                Err(500_u16)
            } else {
                Ok(file)
            }
        })
        .await
        .or_err(ErrorType::InternalError, "WebDAV PUT write failed")?;
        match write_res {
            Ok(f) => file = f,
            Err(code) => return emit_dav_error(session, code, params, resolve_var).await,
        }
    } else {
        loop {
            let chunk_opt = match session.as_downstream_mut().read_request_body().await {
                Ok(opt) => opt,
                Err(err) => {
                    drop(file);
                    cleanup_tmp_file(&parent_fd, &tmp_name).await;
                    return Err(err);
                }
            };
            let Some(chunk) = chunk_opt else {
                break;
            };
            let next_len = written_bytes.saturating_add(chunk.len() as u64);
            if params.max_body_size > 0 && next_len > params.max_body_size {
                drop(file);
                cleanup_tmp_file(&parent_fd, &tmp_name).await;
                return emit_dav_error(session, 413, params, resolve_var).await;
            }
            written_bytes = next_len;
            if chunk.is_empty() {
                continue;
            }
            let tmp_del_fd = parent_fd.try_clone().or_err(
                ErrorType::InternalError,
                "failed to clone WebDAV PUT parent directory handle",
            )?;
            let tmp_del_name = tmp_name.clone();
            let write_res = tokio::task::spawn_blocking(move || {
                let res = file.write_all(&chunk);
                if res.is_err() {
                    drop(file);
                    cleanup_tmp_file_sync(&tmp_del_fd, &tmp_del_name);
                    Err(500_u16)
                } else {
                    Ok(file)
                }
            })
            .await
            .or_err(ErrorType::InternalError, "WebDAV PUT write failed")?;
            match write_res {
                Ok(f) => file = f,
                Err(code) => return emit_dav_error(session, code, params, resolve_var).await,
            }
        }
    }

    let status_res = tokio::task::spawn_blocking(move || -> Result<u16, u16> {
        let sync_ok = file.sync_all();
        drop(file);
        if sync_ok.is_err() {
            cleanup_tmp_file_sync(&parent_fd, &tmp_name);
            return Err(500);
        }
        if let Ok(meta) = rustix::fs::statat(
            &parent_fd,
            &target_name,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            let kind = rustix::fs::FileType::from_raw_mode(meta.st_mode);
            if kind == rustix::fs::FileType::Symlink {
                cleanup_tmp_file_sync(&parent_fd, &tmp_name);
                return Err(403);
            }
            if kind == rustix::fs::FileType::Directory {
                cleanup_tmp_file_sync(&parent_fd, &tmp_name);
                return Err(409);
            }
        }
        if rustix::fs::renameat(&parent_fd, &tmp_name, &parent_fd, &target_name).is_err() {
            cleanup_tmp_file_sync(&parent_fd, &tmp_name);
            return Err(500);
        }
        Ok(if existed { 204 } else { 201 })
    })
    .await
    .or_err(ErrorType::InternalError, "WebDAV PUT blocking task failed")?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn handle_delete<'a, F>(
    session: &mut Session,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let base_owned = base_dir_str.to_owned();
    let uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();
    let disable_symlinks = params.static_cfg.disable_symlinks.clone();

    let status_res = tokio::task::spawn_blocking(move || {
        let resolved = resolve_dav_target_with_policy(
            &base_owned,
            is_alias,
            &uri_owned,
            &prefix_owned,
            &disable_symlinks,
        )?;
        delete_target_sync(&resolved)
    })
    .await
    .or_err(
        ErrorType::InternalError,
        "WebDAV DELETE blocking task failed",
    )?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn handle_mkcol<'a, F>(
    session: &mut Session,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    if let Some(buffered) = session.as_downstream().get_retry_buffer() {
        if !buffered.is_empty() {
            return emit_dav_error(session, 415, params, resolve_var).await;
        }
    } else if let Some(chunk) = session.as_downstream_mut().read_request_body().await?
        && !chunk.is_empty()
    {
        return emit_dav_error(session, 415, params, resolve_var).await;
    }

    let base_owned = base_dir_str.to_owned();
    let uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();
    let disable_symlinks = params.static_cfg.disable_symlinks.clone();
    let access_mode = params.dav_cfg.access_mode;

    let status_res = tokio::task::spawn_blocking(move || {
        let resolved = resolve_dav_target_with_policy(
            &base_owned,
            is_alias,
            &uri_owned,
            &prefix_owned,
            &disable_symlinks,
        )?;
        mkcol_sync(&resolved, access_mode)
    })
    .await
    .or_err(
        ErrorType::InternalError,
        "WebDAV MKCOL blocking task failed",
    )?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn handle_copy_or_move<'a, F>(
    session: &mut Session,
    is_move: bool,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let Some(raw_dest) = session
        .req_header()
        .headers
        .get("destination")
        .and_then(|v| v.to_str().ok())
    else {
        return emit_dav_error(session, 400, params, resolve_var).await;
    };
    let expected_host = session
        .req_header()
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| session.req_header().uri.authority().map(|a| a.as_str()));
    let dst_uri = match parse_destination_with_host(raw_dest, expected_host, params.location_prefix)
    {
        Ok(u) => u,
        Err(code) => return emit_dav_error(session, code, params, resolve_var).await,
    };
    if is_hidden_ht_path(&dst_uri) {
        return emit_dav_error(session, 403, params, resolve_var).await;
    }

    let overwrite = session
        .req_header()
        .headers
        .get("overwrite")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| !v.trim().eq_ignore_ascii_case("f"));

    let base_owned = base_dir_str.to_owned();
    let src_uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();
    let disable_symlinks = params.static_cfg.disable_symlinks.clone();
    let create_full = params.dav_cfg.create_full_put_path;
    let access_mode = params.dav_cfg.access_mode;

    let status_res = tokio::task::spawn_blocking(move || {
        let src = resolve_dav_target_with_policy(
            &base_owned,
            is_alias,
            &src_uri_owned,
            &prefix_owned,
            &disable_symlinks,
        )?;
        let dst = resolve_dav_target_with_policy(
            &base_owned,
            is_alias,
            &dst_uri,
            &prefix_owned,
            &disable_symlinks,
        )?;
        copy_or_move_sync(
            &src,
            &dst,
            is_move,
            overwrite,
            create_full,
            access_mode,
            &disable_symlinks,
        )
    })
    .await
    .or_err(
        ErrorType::InternalError,
        "WebDAV COPY/MOVE blocking task failed",
    )?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn emit_dav_result<'a, F>(
    session: &mut Session,
    status_res: Result<u16, u16>,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    match status_res {
        Ok(code @ (201 | 204)) => {
            let extra: Vec<(HeaderName, HeaderValue)> = Vec::new();
            let sent = LocalResponseWriter::write_buffered_with_ext(
                session,
                code,
                None,
                &extra,
                Bytes::new(),
                (params.policy, params.comp_ext),
                resolve_var,
            )
            .await?;
            Ok((code, sent))
        }
        Ok(other) => {
            let sent = LocalResponseWriter::write_buffered_with_ext(
                session,
                other,
                Some("text/plain; charset=utf-8"),
                &[],
                Bytes::new(),
                (params.policy, params.comp_ext),
                resolve_var,
            )
            .await?;
            Ok((other, sent))
        }
        Err(err_code) => emit_dav_error(session, err_code, params, resolve_var).await,
    }
}

async fn emit_dav_error<'a, F>(
    session: &mut Session,
    status: u16,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let sent = LocalResponseWriter::write_sanitized_error(
        session,
        status,
        false,
        params.policy,
        resolve_var,
    )
    .await?;
    Ok((status, sent))
}

fn check_dav_symlink_policy(
    entry_path: &Path,
    canonical_from: Option<&Path>,
    policy: &DisableSymlinks,
    lstat: &std::fs::Metadata,
) -> Result<(), u16> {
    if !lstat.file_type().is_symlink() {
        return Ok(());
    }
    if let Some(from_dir) = canonical_from
        && !entry_path.starts_with(from_dir)
    {
        return Ok(());
    }
    match policy {
        DisableSymlinks::Off => Ok(()),
        DisableSymlinks::On { .. } => Err(403),
        DisableSymlinks::IfNotOwner { .. } => {
            let target_meta = std::fs::metadata(entry_path).map_err(|_| 403_u16)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if lstat.uid() != target_meta.uid() {
                    return Err(403);
                }
            }
            Ok(())
        }
    }
}

fn ensure_parent_dir_sync(
    parent: &Path,
    canon_root: &Path,
    disable_symlinks: &DisableSymlinks,
    create_full: bool,
) -> Result<(), u16> {
    if let Ok(lstat) = std::fs::symlink_metadata(parent) {
        if lstat.file_type().is_symlink() {
            let canonical_from = match disable_symlinks {
                DisableSymlinks::Off => None,
                DisableSymlinks::On { from } | DisableSymlinks::IfNotOwner { from } => {
                    from.as_deref().and_then(|p| std::fs::canonicalize(p).ok())
                }
            };
            check_dav_symlink_policy(parent, canonical_from.as_deref(), disable_symlinks, &lstat)?;
        }
        let canon_p = std::fs::canonicalize(parent).map_err(|_| 403_u16)?;
        if !canon_p.starts_with(canon_root) {
            return Err(403);
        }
        if !std::fs::metadata(&canon_p).map_err(|_| 409_u16)?.is_dir() {
            return Err(409);
        }
        return Ok(());
    }

    if !create_full {
        return Err(409);
    }

    // Verify deepest existing ancestor is contained within `canon_root` BEFORE creating directories.
    let mut ancestor = parent;
    loop {
        if let Ok(lstat) = std::fs::symlink_metadata(ancestor) {
            if lstat.file_type().is_symlink() {
                return Err(403);
            }
            let canon_a = std::fs::canonicalize(ancestor).map_err(|_| 403_u16)?;
            if !canon_a.starts_with(canon_root) {
                return Err(403);
            }
            if !lstat.is_dir() {
                return Err(409);
            }
            break;
        }
        let Some(up) = ancestor.parent() else {
            return Err(403);
        };
        ancestor = up;
    }

    std::fs::create_dir_all(parent).map_err(|_| 500_u16)?;
    let canon_p = std::fs::canonicalize(parent).map_err(|_| 403_u16)?;
    if !canon_p.starts_with(canon_root) {
        return Err(403);
    }
    Ok(())
}

#[cfg(test)]
fn resolve_dav_target(
    base_dir_str: &str,
    is_alias: bool,
    normalized_uri: &str,
    location_prefix: &str,
) -> Result<ResolvedDavPath, u16> {
    resolve_dav_target_with_policy(
        base_dir_str,
        is_alias,
        normalized_uri,
        location_prefix,
        &DisableSymlinks::Off,
    )
}

fn resolve_dav_target_with_policy(
    base_dir_str: &str,
    is_alias: bool,
    normalized_uri: &str,
    location_prefix: &str,
    disable_symlinks: &DisableSymlinks,
) -> Result<ResolvedDavPath, u16> {
    if normalized_uri.contains('\0') {
        return Err(400);
    }
    let canonical_from = match disable_symlinks {
        DisableSymlinks::Off => None,
        DisableSymlinks::On { from } | DisableSymlinks::IfNotOwner { from } => {
            from.as_deref().and_then(|p| std::fs::canonicalize(p).ok())
        }
    };
    if !matches!(disable_symlinks, DisableSymlinks::Off) {
        let base_lstat = std::fs::symlink_metadata(base_dir_str).map_err(|_| 404_u16)?;
        check_dav_symlink_policy(
            Path::new(base_dir_str),
            canonical_from.as_deref(),
            disable_symlinks,
            &base_lstat,
        )?;
    }
    let canon_root = std::fs::canonicalize(base_dir_str).map_err(|_| 404_u16)?;
    let rel_raw = if is_alias && !location_prefix.is_empty() && !location_prefix.starts_with('~') {
        normalized_uri
            .strip_prefix(location_prefix)
            .unwrap_or(normalized_uri)
    } else {
        normalized_uri
    };
    let rel = rel_raw.trim_matches('/');
    if rel.is_empty() {
        return Ok(ResolvedDavPath {
            target_path: canon_root.clone(),
            canon_root,
        });
    }

    let mut cur = canon_root.clone();
    let mut comps = Vec::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(seg) => {
                if seg
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with(".ht")
                {
                    return Err(403);
                }
                comps.push(seg.to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return Err(403),
        }
    }
    let last_idx = comps.len().saturating_sub(1);
    for (idx, seg) in comps.into_iter().enumerate() {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(lstat) => {
                if lstat.file_type().is_symlink() {
                    check_dav_symlink_policy(
                        &cur,
                        canonical_from.as_deref(),
                        disable_symlinks,
                        &lstat,
                    )?;
                    // Even when `disable_symlinks` is Off, reject dangling symlinks or symlinks
                    // whose target escapes `canon_root` (`NGN-AUDIT-004`).
                    let canon = std::fs::canonicalize(&cur).map_err(|_| 403_u16)?;
                    if !canon.starts_with(&canon_root) {
                        return Err(403);
                    }
                    cur = canon;
                } else if idx < last_idx || lstat.is_dir() {
                    let canon = std::fs::canonicalize(&cur).map_err(|_| 403_u16)?;
                    if !canon.starts_with(&canon_root) {
                        return Err(403);
                    }
                    cur = canon;
                } else {
                    let canon = std::fs::canonicalize(&cur).map_err(|_| 403_u16)?;
                    if !canon.starts_with(&canon_root) {
                        return Err(403);
                    }
                    cur = canon;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = cur.parent()
                    && std::fs::symlink_metadata(parent).is_ok()
                {
                    let canon_p = std::fs::canonicalize(parent).map_err(|_| 403_u16)?;
                    if !canon_p.starts_with(&canon_root) {
                        return Err(403);
                    }
                }
            }
            Err(_) => return Err(403),
        }
    }
    Ok(ResolvedDavPath {
        canon_root,
        target_path: cur,
    })
}

#[cfg(test)]
fn put_file_sync(
    resolved: &ResolvedDavPath,
    payload: &[u8],
    create_full: bool,
    access_mode: u32,
) -> Result<u16, u16> {
    if resolved.target_path == resolved.canon_root {
        return Err(409);
    }
    if let Ok(meta) = std::fs::symlink_metadata(&resolved.target_path) {
        if meta.file_type().is_symlink() {
            return Err(403);
        }
        if meta.is_dir() {
            return Err(409);
        }
    }
    let Some(parent) = resolved.target_path.parent() else {
        return Err(403);
    };
    ensure_parent_dir_sync(
        parent,
        &resolved.canon_root,
        &DisableSymlinks::Off,
        create_full,
    )?;

    let existed = std::fs::symlink_metadata(&resolved.target_path).is_ok();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = resolved
        .target_path
        .file_name()
        .map_or_else(|| "upload".to_owned(), |n| n.to_string_lossy().into_owned());
    let tmp_path = parent.join(format!(
        ".nginora-dav-{}-{}-{seq}.tmp",
        file_name,
        std::process::id()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(access_mode);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(payload)?;
        f.sync_all()?;
        apply_unix_mode(&tmp_path, access_mode)?;
        std::fs::rename(&tmp_path, &resolved.target_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(500);
    }
    Ok(if existed { 204 } else { 201 })
}

fn open_parent_handle(
    path: &Path,
    canon_root: &Path,
) -> Result<(std::fs::File, std::ffi::OsString), u16> {
    let parent = path.parent().ok_or(403_u16)?;
    let name = path.file_name().ok_or(403_u16)?.to_owned();
    let canonical_parent = std::fs::canonicalize(parent).map_err(|_| 403_u16)?;
    if !canonical_parent.starts_with(canon_root) {
        return Err(403);
    }
    let before = std::fs::metadata(&canonical_parent).map_err(|_| 403_u16)?;
    if !before.is_dir() {
        return Err(403);
    }
    let fd = std::fs::File::open(&canonical_parent).map_err(|_| 403_u16)?;
    let after = fd.metadata().map_err(|_| 403_u16)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if before.dev() != after.dev() || before.ino() != after.ino() {
            return Err(403);
        }
    }
    Ok((fd, name))
}

fn delete_target_sync(resolved: &ResolvedDavPath) -> Result<u16, u16> {
    if resolved.target_path == resolved.canon_root {
        return Err(403);
    }
    let (parent_fd, name) = open_parent_handle(&resolved.target_path, &resolved.canon_root)?;
    let meta = rustix::fs::statat(&parent_fd, &name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| 404_u16)?;
    if rustix::fs::FileType::from_raw_mode(meta.st_mode) == rustix::fs::FileType::Directory {
        let dir_fd = rustix::fs::openat(
            &parent_fd,
            &name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| 403_u16)?;
        let dir = rustix::fs::Dir::new(dir_fd).map_err(|_| 500_u16)?;
        let mut dir = dir;
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(|_| 500_u16)?;
            let child = entry.file_name();
            if child.to_bytes() == b"." || child.to_bytes() == b".." {
                continue;
            }
            if child.to_bytes().to_ascii_lowercase().starts_with(b".ht") {
                return Err(403);
            }
            delete_entry_recursive(&dir, child)?;
        }
        rustix::fs::unlinkat(&parent_fd, &name, rustix::fs::AtFlags::REMOVEDIR)
            .map_err(|_| 500_u16)?;
        return Ok(204);
    }
    rustix::fs::unlinkat(&parent_fd, &name, rustix::fs::AtFlags::empty()).map_err(|_| 500_u16)?;
    Ok(204)
}

fn delete_entry_recursive(parent_fd: &rustix::fs::Dir, child: &std::ffi::CStr) -> Result<(), u16> {
    let fd = parent_fd.fd().map_err(|_| 500_u16)?;
    let meta = rustix::fs::statat(fd, child, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| 404_u16)?;
    if rustix::fs::FileType::from_raw_mode(meta.st_mode) == rustix::fs::FileType::Directory {
        let dir_fd = rustix::fs::openat(
            fd,
            child,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| 403_u16)?;
        let dir = rustix::fs::Dir::new(dir_fd).map_err(|_| 500_u16)?;
        let mut dir = dir;
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(|_| 500_u16)?;
            let descendant = entry.file_name();
            if descendant.to_bytes() == b"." || descendant.to_bytes() == b".." {
                continue;
            }
            if descendant
                .to_bytes()
                .to_ascii_lowercase()
                .starts_with(b".ht")
            {
                return Err(403);
            }
            delete_entry_recursive(&dir, descendant)?;
        }
        rustix::fs::unlinkat(fd, child, rustix::fs::AtFlags::REMOVEDIR).map_err(|_| 500_u16)?;
    } else {
        rustix::fs::unlinkat(fd, child, rustix::fs::AtFlags::empty()).map_err(|_| 500_u16)?;
    }
    Ok(())
}

fn mkcol_sync(resolved: &ResolvedDavPath, access_mode: u32) -> Result<u16, u16> {
    let Some(parent) = resolved.target_path.parent() else {
        return Err(403);
    };
    if !parent.is_dir() {
        return Err(409);
    }
    let (parent_fd, name) = open_parent_handle(&resolved.target_path, &resolved.canon_root)?;
    if rustix::fs::mkdirat(
        &parent_fd,
        &name,
        rustix::fs::Mode::from_raw_mode((access_mode & 0o7777) as _),
    )
    .is_err()
    {
        let exists =
            rustix::fs::statat(&parent_fd, &name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).is_ok();
        return Err(if exists { 405 } else { 500 });
    }
    let dir_mode = access_mode | ((access_mode & 0o444) >> 2) | 0o100;
    if let Ok(dir_fd) = rustix::fs::openat(
        &parent_fd,
        &name,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    ) {
        let _ = rustix::fs::fchmod(
            &dir_fd,
            rustix::fs::Mode::from_raw_mode((dir_mode & 0o7777) as _),
        );
    }
    Ok(201)
}

fn copy_or_move_sync(
    src: &ResolvedDavPath,
    dst: &ResolvedDavPath,
    is_move: bool,
    overwrite: bool,
    create_full: bool,
    access_mode: u32,
    disable_symlinks: &DisableSymlinks,
) -> Result<u16, u16> {
    if src.target_path == dst.target_path || dst.target_path == dst.canon_root {
        return Err(403);
    }
    if dst.target_path.starts_with(&src.target_path) {
        return Err(403);
    }
    let (src_parent, src_name) = open_parent_handle(&src.target_path, &src.canon_root)?;
    let src_stat = rustix::fs::statat(
        &src_parent,
        &src_name,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|_| 404_u16)?;
    let src_type = rustix::fs::FileType::from_raw_mode(src_stat.st_mode);
    if src_type == rustix::fs::FileType::Symlink {
        return Err(403);
    }
    if src_type != rustix::fs::FileType::Directory && src_type != rustix::fs::FileType::RegularFile
    {
        return Err(403);
    }
    if src_type == rustix::fs::FileType::Directory {
        validate_tree_at(&src_parent, &src_name)?;
    }
    let Some(dst_parent) = dst.target_path.parent() else {
        return Err(403);
    };
    ensure_parent_dir_sync(dst_parent, &dst.canon_root, disable_symlinks, create_full)?;
    let (dst_parent_fd, dst_name) = open_parent_handle(&dst.target_path, &dst.canon_root)?;
    let dst_stat = rustix::fs::statat(
        &dst_parent_fd,
        &dst_name,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .ok();
    if dst_stat.as_ref().is_some_and(|stat| {
        rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Symlink
    }) {
        return Err(403);
    }
    let dst_existed = dst_stat.is_some();
    if dst_existed && !overwrite {
        return Err(412);
    }
    if let Some(stat) = dst_stat {
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory {
            remove_tree_at(&dst_parent_fd, &dst_name)?;
        } else {
            rustix::fs::unlinkat(&dst_parent_fd, &dst_name, rustix::fs::AtFlags::empty())
                .map_err(|_| 500_u16)?;
        }
    }
    if is_move && rustix::fs::renameat(&src_parent, &src_name, &dst_parent_fd, &dst_name).is_ok() {
        let moved_stat = rustix::fs::statat(
            &dst_parent_fd,
            &dst_name,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        );
        let moved_matches_source = moved_stat.is_ok_and(|stat| {
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == src_type
                && stat.st_dev == src_stat.st_dev
                && stat.st_ino == src_stat.st_ino
        });
        if !moved_matches_source {
            let _ = rustix::fs::unlinkat(&dst_parent_fd, &dst_name, rustix::fs::AtFlags::empty());
            return Err(403);
        }
        return Ok(if dst_existed { 204 } else { 201 });
    }
    if src_type == rustix::fs::FileType::Directory {
        if let Err(code) = copy_tree_at(
            &src_parent,
            &src_name,
            &dst_parent_fd,
            &dst_name,
            access_mode,
        ) {
            let _ = remove_tree_at(&dst_parent_fd, &dst_name);
            return Err(code);
        }
        if is_move {
            let current = rustix::fs::statat(
                &src_parent,
                &src_name,
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|_| 404_u16)?;
            if current.st_dev != src_stat.st_dev || current.st_ino != src_stat.st_ino {
                return Err(403);
            }
            remove_tree_at(&src_parent, &src_name)?;
        }
    } else {
        copy_file_at(
            &src_parent,
            &src_name,
            &dst_parent_fd,
            &dst_name,
            access_mode,
        )?;
        if is_move {
            let current = rustix::fs::statat(
                &src_parent,
                &src_name,
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|_| 404_u16)?;
            if current.st_dev != src_stat.st_dev || current.st_ino != src_stat.st_ino {
                return Err(403);
            }
            rustix::fs::unlinkat(&src_parent, &src_name, rustix::fs::AtFlags::empty())
                .map_err(|_| 500_u16)?;
        }
    }
    Ok(if dst_existed { 204 } else { 201 })
}

fn remove_tree_at(parent: &std::fs::File, name: &std::ffi::OsStr) -> Result<(), u16> {
    let fd = rustix::fs::openat(
        parent,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| 403_u16)?;
    let dir = rustix::fs::Dir::new(fd).map_err(|_| 500_u16)?;
    let mut dir = dir;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|_| 500_u16)?;
        let child = entry.file_name();
        if child.to_bytes() == b"." || child.to_bytes() == b".." {
            continue;
        }
        remove_entry_at(&dir, child)?;
    }
    rustix::fs::unlinkat(parent, name, rustix::fs::AtFlags::REMOVEDIR).map_err(|_| 500_u16)
}

fn remove_entry_at(parent: &rustix::fs::Dir, name: &std::ffi::CStr) -> Result<(), u16> {
    if name.to_bytes().to_ascii_lowercase().starts_with(b".ht") {
        return Err(403);
    }
    let fd = parent.fd().map_err(|_| 500_u16)?;
    let stat =
        rustix::fs::statat(fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).map_err(|_| 404_u16)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory {
        let child_fd = rustix::fs::openat(
            fd,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| 403_u16)?;
        let child_dir = rustix::fs::Dir::new(child_fd).map_err(|_| 500_u16)?;
        let mut child_dir = child_dir;
        while let Some(entry) = child_dir.read() {
            let entry = entry.map_err(|_| 500_u16)?;
            let descendant = entry.file_name();
            if descendant.to_bytes() == b"." || descendant.to_bytes() == b".." {
                continue;
            }
            remove_entry_at(&child_dir, descendant)?;
        }
        rustix::fs::unlinkat(fd, name, rustix::fs::AtFlags::REMOVEDIR).map_err(|_| 500_u16)
    } else {
        rustix::fs::unlinkat(fd, name, rustix::fs::AtFlags::empty()).map_err(|_| 500_u16)
    }
}

fn validate_tree_at(parent: &std::fs::File, name: &std::ffi::OsStr) -> Result<(), u16> {
    let fd = rustix::fs::openat(
        parent,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| 403_u16)?;
    let dir = rustix::fs::Dir::new(fd).map_err(|_| 500_u16)?;
    let mut dir = dir;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|_| 500_u16)?;
        let child = entry.file_name();
        if child.to_bytes() == b"." || child.to_bytes() == b".." {
            continue;
        }
        if child.to_bytes().to_ascii_lowercase().starts_with(b".ht") {
            return Err(403);
        }
        let parent_fd = dir.fd().map_err(|_| 500_u16)?;
        let stat = rustix::fs::statat(parent_fd, child, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| 403_u16)?;
        match rustix::fs::FileType::from_raw_mode(stat.st_mode) {
            rustix::fs::FileType::Directory => {
                let child_fd = rustix::fs::openat(
                    parent_fd,
                    child,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|_| 403_u16)?;
                let child_file = std::fs::File::from(child_fd);
                validate_open_tree(&child_file)?;
            }
            rustix::fs::FileType::RegularFile => {}
            _ => return Err(403),
        }
    }
    Ok(())
}

fn validate_open_tree(directory: &std::fs::File) -> Result<(), u16> {
    let dir = rustix::fs::Dir::read_from(directory).map_err(|_| 500_u16)?;
    let mut dir = dir;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|_| 500_u16)?;
        let child = entry.file_name();
        if child.to_bytes() == b"." || child.to_bytes() == b".." {
            continue;
        }
        if child.to_bytes().to_ascii_lowercase().starts_with(b".ht") {
            return Err(403);
        }
        let parent_fd = dir.fd().map_err(|_| 500_u16)?;
        let stat = rustix::fs::statat(parent_fd, child, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| 403_u16)?;
        match rustix::fs::FileType::from_raw_mode(stat.st_mode) {
            rustix::fs::FileType::Directory => {
                let child_fd = rustix::fs::openat(
                    parent_fd,
                    child,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|_| 403_u16)?;
                validate_open_tree(&std::fs::File::from(child_fd))?;
            }
            rustix::fs::FileType::RegularFile => {}
            _ => return Err(403),
        }
    }
    Ok(())
}

fn copy_file_at(
    src_parent: &std::fs::File,
    src: &std::ffi::OsStr,
    dst_parent: &std::fs::File,
    dst: &std::ffi::OsStr,
    mode: u32,
) -> Result<(), u16> {
    let src_fd = rustix::fs::openat(
        src_parent,
        src,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| 403_u16)?;
    if rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(&src_fd).map_err(|_| 403_u16)?.st_mode)
        != rustix::fs::FileType::RegularFile
    {
        return Err(403);
    }
    let mut src_file = std::fs::File::from(src_fd);
    let dst_fd = rustix::fs::openat(
        dst_parent,
        dst,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::from_raw_mode((mode & 0o7777) as _),
    )
    .map_err(|_| 500_u16)?;
    let mut dst_file = std::fs::File::from(dst_fd);
    let result = std::io::copy(&mut src_file, &mut dst_file).and_then(|_| dst_file.sync_all());
    drop(dst_file);
    if result.is_err() {
        let _ = rustix::fs::unlinkat(dst_parent, dst, rustix::fs::AtFlags::empty());
        return Err(500);
    }
    Ok(())
}

fn copy_tree_at(
    src_parent: &std::fs::File,
    src: &std::ffi::OsStr,
    dst_parent: &std::fs::File,
    dst: &std::ffi::OsStr,
    mode: u32,
) -> Result<(), u16> {
    rustix::fs::mkdirat(
        dst_parent,
        dst,
        rustix::fs::Mode::from_raw_mode(((mode | ((mode & 0o444) >> 2) | 0o100) & 0o7777) as _),
    )
    .map_err(|_| 500_u16)?;
    let src_fd = rustix::fs::openat(
        src_parent,
        src,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| 403_u16)?;
    let dst_fd = rustix::fs::openat(
        dst_parent,
        dst,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| 500_u16)?;
    let src_dir = rustix::fs::Dir::new(src_fd).map_err(|_| 500_u16)?;
    let mut src_dir = src_dir;
    let dst_file = std::fs::File::from(dst_fd);
    while let Some(entry) = src_dir.read() {
        let entry = entry.map_err(|_| 500_u16)?;
        let child = entry.file_name();
        if child.to_bytes() == b"." || child.to_bytes() == b".." {
            continue;
        }
        if child.to_bytes().to_ascii_lowercase().starts_with(b".ht") {
            return Err(403);
        }
        let parent_fd = src_dir.fd().map_err(|_| 500_u16)?;
        let stat = rustix::fs::statat(parent_fd, child, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| 403_u16)?;
        let child_type = rustix::fs::FileType::from_raw_mode(stat.st_mode);
        if child_type == rustix::fs::FileType::Symlink {
            return Err(403);
        }
        if child_type != rustix::fs::FileType::Directory
            && child_type != rustix::fs::FileType::RegularFile
        {
            return Err(403);
        }
        if child_type == rustix::fs::FileType::Directory {
            copy_tree_at(
                &std::fs::File::from(
                    rustix::fs::openat(
                        parent_fd,
                        b".".as_slice(),
                        rustix::fs::OFlags::RDONLY
                            | rustix::fs::OFlags::DIRECTORY
                            | rustix::fs::OFlags::CLOEXEC,
                        rustix::fs::Mode::empty(),
                    )
                    .map_err(|_| 500_u16)?,
                ),
                std::ffi::OsStr::new(child.to_str().map_err(|_| 403_u16)?),
                &dst_file,
                std::ffi::OsStr::new(child.to_str().map_err(|_| 403_u16)?),
                mode,
            )?;
        } else {
            copy_file_at(
                &std::fs::File::from(
                    rustix::fs::openat(
                        parent_fd,
                        b".".as_slice(),
                        rustix::fs::OFlags::RDONLY
                            | rustix::fs::OFlags::DIRECTORY
                            | rustix::fs::OFlags::CLOEXEC,
                        rustix::fs::Mode::empty(),
                    )
                    .map_err(|_| 500_u16)?,
                ),
                std::ffi::OsStr::new(child.to_str().map_err(|_| 403_u16)?),
                &dst_file,
                std::ffi::OsStr::new(child.to_str().map_err(|_| 403_u16)?),
                mode,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[cfg(unix)]
fn apply_unix_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(test)]
#[cfg(not(unix))]
fn apply_unix_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

fn uri_matches_location_prefix(uri: &str, location_prefix: &str) -> bool {
    if location_prefix.is_empty() || location_prefix == "/" || location_prefix.starts_with('~') {
        return true;
    }
    let clean_prefix = location_prefix.trim_end_matches('/');
    if clean_prefix.is_empty() {
        return true;
    }
    uri == clean_prefix || uri.starts_with(&format!("{clean_prefix}/"))
}

fn parse_destination_with_host(
    raw: &str,
    expected_host: Option<&str>,
    location_prefix: &str,
) -> Result<String, u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(400);
    }
    let path_part = if let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let dest_auth = rest.get(..auth_end).ok_or(400_u16)?;
        if dest_auth.is_empty() || dest_auth.contains('@') {
            return Err(400);
        }
        let req_host = expected_host.map(str::trim).filter(|h| !h.is_empty());
        if req_host.is_none_or(|h| !h.eq_ignore_ascii_case(dest_auth)) {
            return Err(403);
        }
        rest.get(auth_end..).unwrap_or("/")
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return Err(400);
    };

    let normalized = parse_destination_path(path_part).ok_or(400_u16)?;
    if !uri_matches_location_prefix(&normalized, location_prefix) {
        return Err(403);
    }
    Ok(normalized)
}

fn parse_destination_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_and_query = if let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let auth = rest.get(..auth_end)?;
        if auth.is_empty() || auth.contains('@') {
            return None;
        }
        rest.get(auth_end..)
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return None;
    };
    let no_frag = path_and_query.split('#').next().unwrap_or(path_and_query);
    let path_only = no_frag.split('?').next().unwrap_or(no_frag);
    if path_only.contains('\0')
        || path_only.contains('\\')
        || path_only.split('/').any(|s| s == "..")
    {
        return None;
    }
    let decoded = normalize_path(path_only, true).ok()?;
    if decoded.contains('\0') || decoded.contains('\\') || decoded.split('/').any(|s| s == "..") {
        return None;
    }
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "nginora_dav_test_{}_{}",
                std::process::id(),
                seq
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
    fn put_mkcol_copy_move_delete_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let root_str = dir.path().to_string_lossy().into_owned();

        // MKCOL /docs -> 201, duplicate -> 405
        let docs =
            resolve_dav_target(&root_str, false, "/docs", "/").map_err(|c| format!("err {c}"))?;
        assert_eq!(
            mkcol_sync(&docs, 0o640).map_err(|c| format!("err {c}"))?,
            201
        );
        assert_eq!(mkcol_sync(&docs, 0o640), Err(405));

        // PUT without create_full_put_path in missing subdir -> 409; with true -> 201, overwrite -> 204
        let nested = resolve_dav_target(&root_str, false, "/docs/sub/note.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(put_file_sync(&nested, b"v1", false, 0o644), Err(409));
        assert_eq!(
            put_file_sync(&nested, b"v1", true, 0o644).map_err(|c| format!("err {c}"))?,
            201
        );
        assert_eq!(
            put_file_sync(&nested, b"v2", true, 0o644).map_err(|c| format!("err {c}"))?,
            204
        );
        assert_eq!(fs::read(&nested.target_path)?, b"v2");

        // COPY + Overwrite: F -> 412, Overwrite: T -> 204
        let copy_dst = resolve_dav_target(&root_str, false, "/docs/note-copy.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            copy_or_move_sync(
                &nested,
                &copy_dst,
                false,
                false,
                true,
                0o644,
                &DisableSymlinks::Off
            )
            .map_err(|c| format!("err {c}"))?,
            201
        );
        assert_eq!(
            copy_or_move_sync(
                &nested,
                &copy_dst,
                false,
                false,
                true,
                0o644,
                &DisableSymlinks::Off
            ),
            Err(412)
        );
        assert_eq!(
            copy_or_move_sync(
                &nested,
                &copy_dst,
                false,
                true,
                true,
                0o644,
                &DisableSymlinks::Off
            )
            .map_err(|c| format!("err {c}"))?,
            204
        );

        // MOVE -> 201 & DELETE -> 204
        let moved = resolve_dav_target(&root_str, false, "/docs/moved.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            copy_or_move_sync(
                &copy_dst,
                &moved,
                true,
                true,
                true,
                0o644,
                &DisableSymlinks::Off
            )
            .map_err(|c| format!("err {c}"))?,
            201
        );
        assert!(!copy_dst.target_path.exists());
        assert_eq!(
            delete_target_sync(&moved).map_err(|c| format!("err {c}"))?,
            204
        );
        assert_eq!(delete_target_sync(&moved), Err(404));

        let collection = resolve_dav_target(&root_str, false, "/docs/collection", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            mkcol_sync(&collection, 0o755).map_err(|c| format!("err {c}"))?,
            201
        );
        let child = resolve_dav_target(&root_str, false, "/docs/collection/child.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            put_file_sync(&child, b"data", false, 0o644).map_err(|c| format!("err {c}"))?,
            201
        );
        let hidden_child = collection.target_path.join(".htaccess");
        fs::write(&hidden_child, b"deny")?;
        assert_eq!(delete_target_sync(&collection), Err(403));
        fs::remove_file(&hidden_child)?;
        assert_eq!(
            delete_target_sync(&collection).map_err(|c| format!("err {c}"))?,
            204
        );
        assert!(!collection.target_path.exists());

        let tree = resolve_dav_target(&root_str, false, "/docs/tree", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            mkcol_sync(&tree, 0o755).map_err(|c| format!("err {c}"))?,
            201
        );
        let tree_child = resolve_dav_target(&root_str, false, "/docs/tree/file.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            put_file_sync(&tree_child, b"tree", false, 0o644).map_err(|c| format!("err {c}"))?,
            201
        );
        let tree_copy = resolve_dav_target(&root_str, false, "/docs/tree-copy", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            copy_or_move_sync(
                &tree,
                &tree_copy,
                false,
                false,
                false,
                0o644,
                &DisableSymlinks::Off
            )
            .map_err(|c| format!("err {c}"))?,
            201
        );
        assert_eq!(fs::read(tree_copy.target_path.join("file.txt"))?, b"tree");
        assert_eq!(
            delete_target_sync(&tree).map_err(|c| format!("err {c}"))?,
            204
        );
        assert_eq!(
            delete_target_sync(&tree_copy).map_err(|c| format!("err {c}"))?,
            204
        );
        Ok(())
    }

    #[test]
    fn destination_and_traversal_reject_parent_escape() {
        assert_eq!(
            parse_destination_path("https://example.com/a/b?x=1"),
            Some("/a/b".to_owned())
        );
        assert_eq!(
            parse_destination_path("https://example.com/a/../etc/passwd"),
            None
        );
        assert_eq!(
            resolve_dav_target("/tmp", false, "/../etc/passwd", "/").err(),
            Some(403)
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_handle_rejects_symlink_escape() -> Result<(), Box<dyn std::error::Error>> {
        let root = TestDir::new()?;
        let outside = TestDir::new()?;
        let link = root.path().join("link");
        std::os::unix::fs::symlink(outside.path(), &link)?;
        let target = link.join("file.txt");
        assert!(matches!(open_parent_handle(&target, root.path()), Err(403)));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn move_rejects_symlinks_inside_directory_tree() -> Result<(), Box<dyn std::error::Error>> {
        let root = TestDir::new()?;
        let outside = TestDir::new()?;
        let source = root.path().join("source");
        fs::create_dir(&source)?;
        fs::write(outside.path().join("secret"), b"secret")?;
        std::os::unix::fs::symlink(outside.path().join("secret"), source.join("link"))?;
        let root_str = root.path().to_string_lossy().into_owned();
        let src = resolve_dav_target(&root_str, false, "/source", "/")
            .map_err(|code| format!("err {code}"))?;
        let dst = resolve_dav_target(&root_str, false, "/moved", "/")
            .map_err(|code| format!("err {code}"))?;
        assert_eq!(
            copy_or_move_sync(&src, &dst, true, false, false, 0o644, &DisableSymlinks::Off),
            Err(403)
        );
        assert!(source.exists());
        assert!(!dst.target_path.exists());
        Ok(())
    }
}
