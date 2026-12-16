//! Tamper-evident hash-chained JSONL audit log (`admin-audit.jsonl`) for `nginora-admin`
//! with restart tail resumption, length-prefixed canonical hashing (`actor.pid` included),
//! and `O_NOFOLLOW` / `0600` / `0750` file hardening (`NGN-SEC-063`).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Mutex;

use crate::auth::ActorIdentity;
use crate::error::AdminError;
use crate::sha256;

/// Genesis hash anchoring entry sequence `1` of the tamper-evident audit chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Default maximum audit entries retained in memory for `GET /v1/audit`.
pub const DEFAULT_AUDIT_RING_CAPACITY: usize = 512;

/// Maximum audit JSONL file size read on startup tail resumption (`16 MiB` safety cap).
const MAX_AUDIT_RESUME_BYTES: u64 = 16 * 1024 * 1024;

/// Single immutable audit log line emitted before returning HTTP `2xx`/`4xx` on mutating endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic audit sequence number (`1`, `2`, ...).
    pub seq: u64,
    /// RFC 3339 UTC timestamp.
    pub ts: String,
    /// Authenticated caller identity (secrets never recorded).
    pub actor: ActorIdentity,
    /// HTTP method (`POST`, `PATCH`, `DELETE`).
    pub method: String,
    /// Request URI path (without secrets).
    pub path: String,
    /// HTTP status code returned to the caller.
    pub status: u16,
    /// Snapshot epoch prior to the operation.
    pub prev_epoch: u64,
    /// Snapshot epoch after the operation.
    pub new_epoch: u64,
    /// Human-readable summary of the mutation or failure.
    pub summary: String,
    /// SHA-256 hex digest of the preceding audit entry (or [`GENESIS_HASH`]).
    pub prev_hash: String,
    /// SHA-256 hex digest over `prev_hash` and the length-prefixed canonical fields of this entry.
    pub entry_hash: String,
}

impl AuditEntry {
    /// Computes the unambiguous length-prefixed canonical SHA-256 digest binding every field
    /// (including `actor.pid`) to `prev_hash` (`NGN-SEC-063`).
    #[must_use]
    pub fn compute_hash(&self) -> String {
        let uid_str = self.actor.uid.map_or_else(String::new, |u| u.to_string());
        let gid_str = self.actor.gid.map_or_else(String::new, |g| g.to_string());
        let pid_str = self.actor.pid.map_or_else(String::new, |p| p.to_string());
        let seq_str = self.seq.to_string();
        let status_str = self.status.to_string();
        let prev_ep_str = self.prev_epoch.to_string();
        let new_ep_str = self.new_epoch.to_string();

        let mut canonical = String::with_capacity(256 + self.summary.len());
        canonical.push_str("nginora-audit-v2|");
        for field in [
            self.prev_hash.as_str(),
            seq_str.as_str(),
            self.ts.as_str(),
            self.actor.transport.as_str(),
            uid_str.as_str(),
            gid_str.as_str(),
            pid_str.as_str(),
            self.actor.subject.as_deref().unwrap_or(""),
            self.actor.role.as_str(),
            self.method.as_str(),
            self.path.as_str(),
            status_str.as_str(),
            prev_ep_str.as_str(),
            new_ep_str.as_str(),
            self.summary.as_str(),
        ] {
            let _ = write!(canonical, "{}:{field};", field.len());
        }
        sha256::digest_hex(canonical.as_bytes())
    }
}

/// Parameters required to record an audit event.
#[derive(Debug, Clone)]
pub struct AuditRecordInput {
    /// Caller identity.
    pub actor: ActorIdentity,
    /// HTTP method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Resulting HTTP status code.
    pub status: u16,
    /// Epoch before mutation.
    pub prev_epoch: u64,
    /// Epoch after mutation.
    pub new_epoch: u64,
    /// Safe redacted summary.
    pub summary: String,
}

/// Verification report returned by [`AuditLog::verify_entries`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerification {
    /// `true` iff every entry hash and predecessor link is cryptographically valid.
    pub valid: bool,
    /// Total entries checked.
    pub checked_entries: usize,
    /// First sequence number where tampering or breakage was detected, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_invalid_seq: Option<u64>,
    /// Latest valid tip hash.
    pub tip_hash: String,
}

#[derive(Debug)]
struct AuditLogInner {
    next_seq: u64,
    last_hash: String,
    entries: VecDeque<AuditEntry>,
    capacity: usize,
    file_path: Option<PathBuf>,
    initialized_from_disk: bool,
}

/// Thread-safe, tamper-evident JSONL audit logger with non-blocking file persistence and
/// automatic hash-chain continuation across daemon restarts.
#[derive(Debug, Clone)]
pub struct AuditLog {
    inner: Arc<Mutex<AuditLogInner>>,
}

impl AuditLog {
    /// Creates a new [`AuditLog`] optionally persisted to `file_path`.
    ///
    /// Existing JSONL files at `file_path` are verified and resumed lazily via `spawn_blocking`
    /// on first access so constructors never perform synchronous disk I/O on async workers.
    #[must_use]
    pub fn new(file_path: Option<PathBuf>) -> Self {
        Self::with_capacity(file_path, DEFAULT_AUDIT_RING_CAPACITY)
    }

    /// Creates a new [`AuditLog`] with an explicit in-memory ring capacity.
    #[must_use]
    pub fn with_capacity(file_path: Option<PathBuf>, capacity: usize) -> Self {
        let initialized_from_disk = file_path.is_none();
        Self {
            inner: Arc::new(Mutex::new(AuditLogInner {
                next_seq: 1,
                last_hash: GENESIS_HASH.to_owned(),
                entries: VecDeque::with_capacity(capacity.min(1024)),
                capacity: capacity.max(1),
                file_path,
                initialized_from_disk,
            })),
        }
    }

    /// Explicitly verifies and resumes an existing JSONL audit chain from disk via `spawn_blocking`.
    pub async fn ensure_resumed(&self) -> Result<(), AdminError> {
        let mut guard = self.inner.lock().await;
        ensure_initialized_locked(&mut guard).await
    }

    /// Records a hash-chained audit entry, flushing the JSONL line to disk via `spawn_blocking`
    /// (never blocking Tokio worker threads) BEFORE returning.
    pub async fn record(&self, input: AuditRecordInput) -> Result<AuditEntry, AdminError> {
        let mut guard = self.inner.lock().await;
        ensure_initialized_locked(&mut guard).await?;

        let ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

        let mut entry = AuditEntry {
            seq: guard.next_seq,
            ts,
            actor: input.actor,
            method: input.method,
            path: input.path,
            status: input.status,
            prev_epoch: input.prev_epoch,
            new_epoch: input.new_epoch,
            summary: input.summary,
            prev_hash: guard.last_hash.clone(),
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash();

        let serialized_line = serde_json::to_string(&entry).map_err(|err| {
            AdminError::internal(format!("failed to serialize audit entry: {err}"))
        })?;

        if let Some(path) = guard.file_path.clone() {
            tokio::task::spawn_blocking(move || append_audit_line(&path, &serialized_line))
                .await
                .map_err(|err| {
                    AdminError::internal(format!("audit log writer task failed: {err}"))
                })?
                .map_err(|err| {
                    AdminError::internal(format!("failed to write audit log entry: {err}"))
                })?;
        }

        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.last_hash = entry.entry_hash.clone();
        if guard.entries.len() >= guard.capacity {
            guard.entries.pop_front();
        }
        guard.entries.push_back(entry.clone());

        Ok(entry)
    }

    /// Returns a snapshot of recent in-memory audit entries (newest last) and chain verification.
    pub async fn recent(&self, limit: usize) -> (Vec<AuditEntry>, AuditVerification) {
        let mut guard = self.inner.lock().await;
        if let Err(err) = ensure_initialized_locked(&mut guard).await {
            tracing::warn!(error = %err, "failed to resume existing audit log chain on read");
            return (
                Vec::new(),
                AuditVerification {
                    valid: false,
                    checked_entries: 0,
                    first_invalid_seq: Some(1),
                    tip_hash: GENESIS_HASH.to_owned(),
                },
            );
        }
        let all: Vec<AuditEntry> = guard.entries.iter().cloned().collect();
        let verification = Self::verify_entries(&all);
        let skip = all.len().saturating_sub(limit);
        let sliced = all.into_iter().skip(skip).collect();
        (sliced, verification)
    }

    /// Verifies cryptographic hash-chain integrity and contiguous sequence numbers of an ordered
    /// slice of [`AuditEntry`] records (supports rotated in-memory tails where `first.seq > 1`).
    #[must_use]
    pub fn verify_entries(entries: &[AuditEntry]) -> AuditVerification {
        Self::verify_entries_internal(entries, false)
    }

    /// Verifies complete audit log integrity anchored strictly at genesis (`seq == 1`,
    /// `prev_hash == GENESIS_HASH`), rejecting prefix deletion or sequence gaps (`NGN-AUDIT-057`).
    #[must_use]
    pub fn verify_full_chain(entries: &[AuditEntry]) -> AuditVerification {
        Self::verify_entries_internal(entries, true)
    }

    fn verify_entries_internal(entries: &[AuditEntry], require_genesis: bool) -> AuditVerification {
        let mut expected_prev: Option<&str> = None;
        let mut expected_seq: Option<u64> = None;
        let mut tip_hash = GENESIS_HASH.to_owned();

        for entry in entries {
            if let Some(seq) = expected_seq
                && entry.seq != seq
            {
                return AuditVerification {
                    valid: false,
                    checked_entries: entries.len(),
                    first_invalid_seq: Some(entry.seq),
                    tip_hash,
                };
            }
            if let Some(prev) = expected_prev
                && entry.prev_hash != prev
            {
                return AuditVerification {
                    valid: false,
                    checked_entries: entries.len(),
                    first_invalid_seq: Some(entry.seq),
                    tip_hash,
                };
            }
            if expected_prev.is_none()
                && ((require_genesis && (entry.seq != 1 || entry.prev_hash != GENESIS_HASH))
                    || (entry.seq == 1 && entry.prev_hash != GENESIS_HASH))
            {
                return AuditVerification {
                    valid: false,
                    checked_entries: entries.len(),
                    first_invalid_seq: Some(entry.seq),
                    tip_hash,
                };
            }
            let recomputed = entry.compute_hash();
            if recomputed != entry.entry_hash {
                return AuditVerification {
                    valid: false,
                    checked_entries: entries.len(),
                    first_invalid_seq: Some(entry.seq),
                    tip_hash,
                };
            }
            expected_prev = Some(entry.entry_hash.as_str());
            expected_seq = Some(entry.seq.saturating_add(1));
            tip_hash = entry.entry_hash.clone();
        }

        AuditVerification {
            valid: true,
            checked_entries: entries.len(),
            first_invalid_seq: None,
            tip_hash,
        }
    }

    /// Parses and verifies a JSONL audit log file contents string from genesis (`seq == 1`).
    pub fn verify_jsonl_str(contents: &str) -> Result<AuditVerification, AdminError> {
        let entries = parse_audit_jsonl(contents)?;
        Ok(Self::verify_full_chain(&entries))
    }
}

fn parse_audit_jsonl(contents: &str) -> Result<Vec<AuditEntry>, AdminError> {
    let mut entries = Vec::new();
    for (line_no, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(trimmed).map_err(|err| {
            AdminError::validation(
                "NGN-E0422",
                format!(
                    "malformed audit JSONL at line {}: {err}",
                    line_no.saturating_add(1)
                ),
                Vec::new(),
            )
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

async fn ensure_initialized_locked(guard: &mut AuditLogInner) -> Result<(), AdminError> {
    if guard.initialized_from_disk {
        return Ok(());
    }
    let Some(path) = guard.file_path.clone() else {
        guard.initialized_from_disk = true;
        return Ok(());
    };
    let capacity = guard.capacity;
    let resumed = tokio::task::spawn_blocking(move || resume_audit_file_blocking(&path, capacity))
        .await
        .map_err(|err| AdminError::internal(format!("audit log resume worker failed: {err}")))??;

    if let Some((next_seq, last_hash, tail)) = resumed {
        guard.next_seq = next_seq;
        guard.last_hash = last_hash;
        guard.entries = tail;
    }
    guard.initialized_from_disk = true;
    Ok(())
}

fn resume_audit_file_blocking(
    path: &Path,
    capacity: usize,
) -> Result<Option<(u64, String, VecDeque<AuditEntry>)>, AdminError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AdminError::internal(format!(
                "failed to stat audit log '{}': {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AdminError::internal(format!(
            "audit log '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Ok(None);
    }
    if meta.len() > MAX_AUDIT_RESUME_BYTES {
        return Err(AdminError::internal(format!(
            "audit log '{}' exceeds {} MiB resume safety bound",
            path.display(),
            MAX_AUDIT_RESUME_BYTES / (1024 * 1024)
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|err| {
        AdminError::internal(format!(
            "failed to open existing audit log '{}': {err}",
            path.display()
        ))
    })?;
    let mut contents = String::new();
    file.take(MAX_AUDIT_RESUME_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|err| {
            AdminError::internal(format!(
                "failed to read existing audit log '{}': {err}",
                path.display()
            ))
        })?;

    let entries = parse_audit_jsonl(&contents)?;
    if entries.is_empty() {
        return Ok(None);
    }
    let verification = AuditLog::verify_full_chain(&entries);
    if !verification.valid {
        return Err(AdminError::internal(format!(
            "existing audit log '{}' failed hash-chain verification at seq {:?}",
            path.display(),
            verification.first_invalid_seq
        )));
    }

    let next_seq = entries.last().map_or(1, |last| last.seq.saturating_add(1));
    let last_hash = verification.tip_hash;
    let skip = entries.len().saturating_sub(capacity);
    let tail: VecDeque<AuditEntry> = entries.into_iter().skip(skip).collect();
    Ok(Some((next_seq, last_hash, tail)))
}

fn ensure_secure_parent_dir(parent: &Path) -> std::io::Result<()> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "audit log parent path is a symlink or not a directory",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o750);
                builder.create(parent)?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(parent)?;
            }
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

fn append_audit_line(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_secure_parent_dir(parent)?;
    }

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to write audit log to symlink or non-regular file",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }

    let mut file = opts.open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened audit log descriptor is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}
