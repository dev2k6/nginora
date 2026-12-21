//! Atomic `0700` / `0600` certificate and ACME account persistence (`CertPersistence`).
//!
//! All disk I/O runs exclusively inside `tokio::task::spawn_blocking` so Pingora and Tokio
//! async worker threads are never blocked. Hardened with `symlink_metadata`, `O_NOFOLLOW`,
//! open-FD permission verification, and kernel advisory `Flock` + `(dev, ino)` lease locking
//! (`NGN-SEC-070`).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nginora_config::SecretString;
#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg, OFlag};
use openssl::pkey::PKey;
use openssl::x509::X509;
use serde::{Deserialize, Serialize};

use crate::challenge::normalize_sni_domain;
use crate::error::AcmeError;
use crate::x509::parse_leaf_cert_metadata_from_pem;

/// Monotonic counter ensuring unique `.tmp.<pid>.<seq>.<nanos>` filenames during concurrent atomic writes.
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Upper bound (`4 MiB`) on individual PEM / JSON files read from ACME storage.
const MAX_STORAGE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum retry attempts when opening & `flock`-verifying `(dev, ino)` on `.renewal.lock`.
const MAX_FLOCK_OPEN_RETRIES: usize = 4;

/// On-disk metadata stored alongside `fullchain.pem` and `privkey.pem` at
/// `certs/<domain>/meta.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCertMeta {
    /// Primary domain key for this certificate bundle.
    pub primary_domain: String,
    /// Full list of DNS Subject Alternative Names covered by the certificate.
    pub domains: Vec<String>,
    /// Unix timestamp (UTC seconds) when Nginora persisted this certificate.
    pub issued_at_unix: i64,
    /// X.509 `notBefore` Unix timestamp (UTC seconds).
    pub not_before_unix: i64,
    /// X.509 `notAfter` Unix timestamp (UTC seconds).
    pub not_after_unix: i64,
    /// Certificate issuer Common Name.
    pub issuer: String,
    /// Key algorithm identifier (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`).
    pub key_type: String,
}

/// Complete issued TLS certificate bundle in memory, ready for atomic `CertStore` publication.
///
/// `privkey_pem` is stored as [`SecretString`] so debug logging and Admin API serialization
/// always output `"[REDACTED]"`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedCertificate {
    /// Primary domain name.
    pub primary_domain: String,
    /// All DNS Subject Alternative Names covered by this certificate.
    pub domains: Vec<String>,
    /// Full PEM certificate chain (`leaf` + intermediates).
    pub fullchain_pem: String,
    /// PEM-encoded PKCS#8 private key (`"[REDACTED]"` in `Debug`/`Display`/`Serialize`).
    pub privkey_pem: SecretString,
    /// Issuance Unix timestamp (UTC seconds).
    pub issued_at_unix: i64,
    /// X.509 `notBefore` Unix timestamp (UTC seconds).
    pub not_before_unix: i64,
    /// X.509 `notAfter` Unix timestamp (UTC seconds).
    pub not_after_unix: i64,
    /// Certificate issuer Common Name.
    pub issuer: String,
    /// Key algorithm identifier (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`).
    pub key_type: String,
}

impl fmt::Debug for IssuedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCertificate")
            .field("primary_domain", &self.primary_domain)
            .field("domains", &self.domains)
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("issuer", &self.issuer)
            .field("key_type", &self.key_type)
            .field("privkey_pem", &self.privkey_pem)
            .finish()
    }
}

impl IssuedCertificate {
    /// Constructs an [`IssuedCertificate`] by parsing `not_before`, `not_after`, and `issuer`
    /// directly from the leaf X.509 certificate in `fullchain_pem`.
    pub fn from_pem_bundle(
        domains: Vec<String>,
        fullchain_pem: String,
        privkey_pem: SecretString,
        key_type: impl Into<String>,
        issued_at_unix: i64,
    ) -> Result<Self, AcmeError> {
        let primary_domain = domains.first().cloned().ok_or_else(|| {
            AcmeError::Config("certificate requires at least one domain".to_owned())
        })?;
        let parsed = parse_leaf_cert_metadata_from_pem(&fullchain_pem)?;
        Ok(Self {
            primary_domain,
            domains,
            fullchain_pem,
            privkey_pem,
            issued_at_unix,
            not_before_unix: parsed.not_before_unix,
            not_after_unix: parsed.not_after_unix,
            issuer: parsed.issuer,
            key_type: key_type.into(),
        })
    }

    /// Remaining seconds before expiry at `now_unix` (`0` if already expired).
    #[must_use]
    pub fn remaining_secs(&self, now_unix: i64) -> u64 {
        if self.not_after_unix <= now_unix {
            0
        } else {
            u64::try_from(self.not_after_unix.saturating_sub(now_unix)).unwrap_or(0)
        }
    }

    /// Total validity window in seconds (`not_after - not_before`).
    #[must_use]
    pub fn total_lifetime_secs(&self) -> u64 {
        if self.not_after_unix <= self.not_before_unix {
            0
        } else {
            u64::try_from(self.not_after_unix.saturating_sub(self.not_before_unix)).unwrap_or(0)
        }
    }

    /// Determines whether this certificate should be renewed at `now_unix` according to
    /// `docs/WAF_ACME_AND_ADMIN_API.md` §2.3:
    /// - Already expired (`now_unix >= not_after_unix`), OR
    /// - Remaining lifetime `< renew_before` (default `30d`), OR
    /// - Remaining lifetime `< 33%` of total certificate lifetime (supporting short-lived 6-day ACME profiles).
    #[must_use]
    pub fn needs_renewal(&self, now_unix: i64, renew_before: Duration) -> bool {
        if now_unix >= self.not_after_unix {
            return true;
        }
        let remaining = self.remaining_secs(now_unix);
        if remaining < renew_before.as_secs() {
            return true;
        }
        let total = self.total_lifetime_secs();
        if total == 0 {
            return true;
        }
        remaining.saturating_mul(100) < total.saturating_mul(33)
    }

    /// Produces a non-secret summary suitable for `GET /v1/certs` and Prometheus expiry gauges.
    #[must_use]
    pub fn summary(&self, now_unix: i64) -> CertificateSummary {
        let rem_secs = self.remaining_secs(now_unix);
        CertificateSummary {
            primary_domain: self.primary_domain.clone(),
            domains: self.domains.clone(),
            issuer: self.issuer.clone(),
            not_before_unix: self.not_before_unix,
            not_after_unix: self.not_after_unix,
            days_remaining: rem_secs / 86_400,
            source: "acme".to_owned(),
            key_type: self.key_type.clone(),
        }
    }

    fn to_meta(&self) -> StoredCertMeta {
        StoredCertMeta {
            primary_domain: self.primary_domain.clone(),
            domains: self.domains.clone(),
            issued_at_unix: self.issued_at_unix,
            not_before_unix: self.not_before_unix,
            not_after_unix: self.not_after_unix,
            issuer: self.issuer.clone(),
            key_type: self.key_type.clone(),
        }
    }
}

/// Redacted certificate metadata returned to `nginora-admin` (`GET /v1/certs`) and `nginora-cli`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateSummary {
    /// Primary certificate domain.
    pub primary_domain: String,
    /// Covered Subject Alternative Names.
    pub domains: Vec<String>,
    /// Issuer Common Name.
    pub issuer: String,
    /// `notBefore` Unix timestamp (seconds).
    pub not_before_unix: i64,
    /// `notAfter` Unix timestamp (seconds).
    pub not_after_unix: i64,
    /// Whole days remaining before expiration.
    pub days_remaining: u64,
    /// Certificate source (`"acme"`).
    pub source: String,
    /// Key algorithm (`"ecdsa-p256"`, etc.).
    pub key_type: String,
}

/// Sanitizes a domain name into a safe single-component directory name under `certs/`,
/// mapping leading `*.` wildcards to `_wildcard_.` and rejecting traversal characters.
pub fn sanitize_domain_dir_name(domain: &str) -> Result<String, AcmeError> {
    let norm = normalize_sni_domain(domain);
    if norm.is_empty()
        || norm == "."
        || norm == ".."
        || norm.starts_with('.')
        || norm.contains("..")
        || norm.contains('/')
        || norm.contains('\\')
        || norm.contains('\0')
        || norm.contains('_')
    {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "domain contains forbidden path or underscore characters".to_owned(),
        });
    }

    let mapped = if let Some(rest) = norm.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err(AcmeError::InvalidDomain {
                domain: domain.to_owned(),
                reason: "malformed wildcard domain".to_owned(),
            });
        }
        format!("_wildcard_.{rest}")
    } else if norm.contains('*') {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "wildcard `*` is only permitted as a leading `*.` label".to_owned(),
        });
    } else {
        norm
    };

    if !mapped
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "domain contains non-hostname characters".to_owned(),
        });
    }

    Ok(mapped)
}

/// Permission-hardened (`0700` dirs, `0600` files) atomic ACME storage manager.
///
/// Layout (`docs/WAF_ACME_AND_ADMIN_API.md` §2.3):
/// - `<root>/account.json` (`0600`)
/// - `<root>/certs/<domain>/fullchain.pem` (`0600`)
/// - `<root>/certs/<domain>/privkey.pem` (`0600`)
/// - `<root>/certs/<domain>/meta.json` (`0600`)
#[derive(Debug, Clone)]
pub struct CertPersistence {
    root: PathBuf,
}

impl CertPersistence {
    /// Creates a [`CertPersistence`] handle rooted at `storage_dir`.
    #[must_use]
    pub fn new(storage_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: storage_dir.into(),
        }
    }

    /// Returns the base ACME storage directory path.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    /// Returns the path to `account.json`.
    #[must_use]
    pub fn account_path(&self) -> PathBuf {
        self.root.join("account.json")
    }

    /// Returns the directory path for a specific domain (`<root>/certs/<sanitized_domain>`).
    pub fn cert_dir_for(&self, primary_domain: &str) -> Result<PathBuf, AcmeError> {
        let dir_name = sanitize_domain_dir_name(primary_domain)?;
        Ok(self.root.join("certs").join(dir_name))
    }

    /// Ensures `<root>` and `<root>/certs` exist with strict `0700` permissions on `spawn_blocking`.
    pub async fn ensure_initialized(&self) -> Result<(), AcmeError> {
        let root = self.root.clone();
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            ensure_dir_0700(&root.join("certs"))?;
            Ok(())
        })
        .await
    }

    /// Atomically persists serialized `instant_acme::AccountCredentials` JSON (`SecretString`)
    /// to `<root>/account.json` with mode `0600`.
    pub async fn save_account_json(&self, credentials_json: SecretString) -> Result<(), AcmeError> {
        let root = self.root.clone();
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            let path = root.join("account.json");
            atomic_write_0600(&root, &path, credentials_json.expose().as_bytes())
        })
        .await
    }

    /// Loads `<root>/account.json` if it exists, rejecting symlinks (`NGN-SEC-070`) and
    /// group/world-accessible permissions (`mode & 0o077 != 0`).
    pub async fn load_account_json(&self) -> Result<Option<SecretString>, AcmeError> {
        let root = self.root.clone();
        let path = self.account_path();
        run_blocking(move || {
            let Some(_meta) = reject_if_symlink(&path)? else {
                return Ok(None);
            };
            verify_secret_file_mode_0600(&path)?;
            let content = read_regular_file_nofollow(&root, &path, true)?;
            Ok(Some(SecretString::new(content)))
        })
        .await
    }

    /// Atomically writes `fullchain.pem`, `privkey.pem`, and `meta.json` with `0600` permissions
    /// inside `<root>/certs/<domain>/` (`0700`).
    pub async fn save_certificate(&self, cert: IssuedCertificate) -> Result<(), AcmeError> {
        let root = self.root.clone();
        let cert_dir = self.cert_dir_for(&cert.primary_domain)?;
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            ensure_dir_0700(&root.join("certs"))?;
            ensure_dir_0700(&cert_dir)?;

            verify_leaf_cert_matches_private_key(&cert.fullchain_pem, cert.privkey_pem.expose())?;

            let meta_bytes = serde_json::to_vec_pretty(&cert.to_meta())?;
            // Write public chain first, then private key with strict 0600 mode, then meta commit marker.
            atomic_write_0600(
                &root,
                &cert_dir.join("fullchain.pem"),
                cert.fullchain_pem.as_bytes(),
            )?;
            atomic_write_0600(
                &root,
                &cert_dir.join("privkey.pem"),
                cert.privkey_pem.expose().as_bytes(),
            )?;
            atomic_write_0600(&root, &cert_dir.join("meta.json"), &meta_bytes)?;
            Ok(())
        })
        .await
    }

    /// Loads a persisted certificate bundle for `primary_domain` if present on disk, rejecting
    /// symlinks (`NGN-SEC-070`) and verifying `0600` permissions on `privkey.pem`.
    pub async fn load_certificate(
        &self,
        primary_domain: &str,
    ) -> Result<Option<IssuedCertificate>, AcmeError> {
        let cert_dir = self.cert_dir_for(primary_domain)?;
        let root = self.root.clone();
        let fallback_domain = normalize_sni_domain(primary_domain);
        run_blocking(move || load_cert_from_dir_sync(&root, &cert_dir, Some(&fallback_domain)))
            .await
    }

    /// Scans `<root>/certs/*` on `spawn_blocking` and loads all persisted certificate bundles,
    /// rejecting any planted symlinks inside `<root>` or `<root>/certs` (`NGN-SEC-070`).
    pub async fn load_all_certificates(&self) -> Result<Vec<IssuedCertificate>, AcmeError> {
        let root = self.root.clone();
        let certs_root = self.root.join("certs");
        run_blocking(move || {
            if reject_if_symlink(&root)?.is_none() {
                return Ok(Vec::new());
            }
            let Some(certs_meta) = reject_if_symlink(&certs_root)? else {
                return Ok(Vec::new());
            };
            if !certs_meta.is_dir() {
                return Err(AcmeError::io(
                    &certs_root,
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "`certs` path is not a directory",
                    ),
                ));
            }

            let _certs_fd = open_storage_directory(&root, &certs_root)?;
            let entries = fs::read_dir(&certs_root).map_err(|e| AcmeError::io(&certs_root, e))?;
            let mut loaded = Vec::new();
            for entry_res in entries {
                let entry = entry_res.map_err(|e| AcmeError::io(&certs_root, e))?;
                let path = entry.path();
                // `DirEntry::file_type()` inspects lstat without following symlinks (`NGN-SEC-070`).
                let ft = entry.file_type().map_err(|e| AcmeError::io(&path, e))?;
                if ft.is_symlink() {
                    return Err(AcmeError::SymlinkRejected { path });
                }
                if !ft.is_dir() {
                    continue;
                }
                let dir_name = entry.file_name().to_str().map(|name| {
                    name.strip_prefix("_wildcard_.")
                        .map_or_else(|| name.to_owned(), |rest| format!("*.{rest}"))
                });
                if let Some(cert) = load_cert_from_dir_sync(&root, &path, dir_name.as_deref())? {
                    loaded.push(cert);
                }
            }
            loaded.sort_by(|a, b| a.primary_domain.cmp(&b.primary_domain));
            Ok(loaded)
        })
        .await
    }

    /// Acquires an exclusive kernel advisory `Flock` renewal lease on
    /// `<root>/certs/<domain>/.renewal.lock` (`0600`, `O_NOFOLLOW`), verifying `(dev, ino)`
    /// consistency while holding `LOCK_EX` to prevent stale-unlink TOCTOU races (`NGN-SEC-070`).
    pub async fn try_acquire_lease(
        &self,
        primary_domain: &str,
        lease_ttl: Duration,
    ) -> Result<DomainLeaseGuard, AcmeError> {
        let root = self.root.clone();
        let cert_dir = self.cert_dir_for(primary_domain)?;
        let domain_label = primary_domain.to_owned();
        run_blocking(move || {
            ensure_dir_0700(&root)?;
            ensure_dir_0700(&root.join("certs"))?;
            ensure_dir_0700(&cert_dir)?;

            let lock_path = cert_dir.join(".renewal.lock");
            acquire_flock_lease_sync(&lock_path, &domain_label, lease_ttl)
        })
        .await
    }
}

/// Handle representing an acquired per-domain kernel advisory `Flock` lease; call
/// [`DomainLeaseGuard::release`] after renewal finishes.
#[derive(Debug)]
pub struct DomainLeaseGuard {
    lock_path: PathBuf,
    #[cfg(unix)]
    flock: Option<Flock<File>>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl DomainLeaseGuard {
    /// Verifies `(dev, ino)` while still holding `LOCK_EX`, unlinks `.renewal.lock`, and unlocks
    /// the kernel advisory lock on `spawn_blocking` (`NGN-SEC-070`).
    pub async fn release(mut self) -> Result<(), AcmeError> {
        run_blocking(move || {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Some(locked) = self.flock.take() {
                    if let Ok(path_meta) = fs::symlink_metadata(&self.lock_path)
                        && !path_meta.file_type().is_symlink()
                        && path_meta.dev() == self.dev
                        && path_meta.ino() == self.ino
                    {
                        fs::remove_file(&self.lock_path)
                            .map_err(|e| AcmeError::io(&self.lock_path, e))?;
                    }
                    let _ = locked.unlock();
                }
            }
            #[cfg(not(unix))]
            {
                if self.lock_path.exists() {
                    fs::remove_file(&self.lock_path)
                        .map_err(|e| AcmeError::io(&self.lock_path, e))?;
                }
            }
            Ok(())
        })
        .await
    }
}

#[cfg(unix)]
fn acquire_flock_lease_sync(
    lock_path: &Path,
    domain_label: &str,
    lease_ttl: Duration,
) -> Result<DomainLeaseGuard, AcmeError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    for _ in 0..MAX_FLOCK_OPEN_RETRIES {
        if let Some(existing_meta) = reject_if_symlink(lock_path)?
            && !existing_meta.file_type().is_file()
        {
            return Err(AcmeError::io(
                lock_path,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "`.renewal.lock` is not a regular file",
                ),
            ));
        }

        let mut opts = OpenOptions::new();
        opts.read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(OFlag::O_NOFOLLOW.bits() | OFlag::O_NONBLOCK.bits());

        let file = match opts.open(lock_path) {
            Ok(f) => f,
            Err(err) if err.raw_os_error() == Some(nix::libc::ELOOP) => {
                return Err(AcmeError::SymlinkRejected {
                    path: lock_path.to_path_buf(),
                });
            }
            Err(err) => return Err(AcmeError::io(lock_path, err)),
        };

        let fd_meta = file.metadata().map_err(|e| AcmeError::io(lock_path, e))?;
        if !fd_meta.is_file() {
            return Err(AcmeError::io(
                lock_path,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "opened `.renewal.lock` FD is not a regular file",
                ),
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AcmeError::io(lock_path, e))?;

        let mut locked = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(l) => l,
            Err((_f, errno))
                if errno == nix::errno::Errno::EWOULDBLOCK
                    || errno == nix::errno::Errno::EAGAIN =>
            {
                return Err(AcmeError::LeaseBusy {
                    domain: domain_label.to_owned(),
                });
            }
            Err((_f, errno)) => {
                return Err(AcmeError::io(
                    lock_path,
                    std::io::Error::from_raw_os_error(errno as i32),
                ));
            }
        };

        // Verify while holding LOCK_EX that `lock_path` on disk still points to our locked `(dev, ino)`
        // (guards against a concurrent `release()` unlinking the previous inode right after our `open()`).
        let current_path_meta = match fs::symlink_metadata(lock_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let _ = locked.unlock();
                continue;
            }
            Err(err) => return Err(AcmeError::io(lock_path, err)),
        };
        if current_path_meta.file_type().is_symlink() {
            let _ = locked.unlock();
            return Err(AcmeError::SymlinkRejected {
                path: lock_path.to_path_buf(),
            });
        }
        let fd_dev = fd_meta.dev();
        let fd_ino = fd_meta.ino();
        if current_path_meta.dev() != fd_dev || current_path_meta.ino() != fd_ino {
            let _ = locked.unlock();
            continue;
        }

        locked.set_len(0).map_err(|e| AcmeError::io(lock_path, e))?;
        locked
            .seek(SeekFrom::Start(0))
            .map_err(|e| AcmeError::io(lock_path, e))?;
        let now_secs = current_unix_timestamp();
        let payload = format!(
            "pid={}\nts={now_secs}\nttl_secs={}\n",
            std::process::id(),
            lease_ttl.as_secs()
        );
        locked
            .write_all(payload.as_bytes())
            .map_err(|e| AcmeError::io(lock_path, e))?;
        locked.sync_all().map_err(|e| AcmeError::io(lock_path, e))?;

        return Ok(DomainLeaseGuard {
            lock_path: lock_path.to_path_buf(),
            flock: Some(locked),
            dev: fd_dev,
            ino: fd_ino,
        });
    }

    Err(AcmeError::LeaseBusy {
        domain: domain_label.to_owned(),
    })
}

#[cfg(not(unix))]
fn acquire_flock_lease_sync(
    lock_path: &Path,
    domain_label: &str,
    lease_ttl: Duration,
) -> Result<DomainLeaseGuard, AcmeError> {
    let _ = lease_ttl;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    match opts.open(lock_path) {
        Ok(mut file) => {
            let now_secs = current_unix_timestamp();
            let payload = format!("pid={}\nts={now_secs}\n", std::process::id());
            file.write_all(payload.as_bytes())
                .map_err(|e| AcmeError::io(lock_path, e))?;
            file.sync_all().map_err(|e| AcmeError::io(lock_path, e))?;
            Ok(DomainLeaseGuard {
                lock_path: lock_path.to_path_buf(),
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(AcmeError::LeaseBusy {
            domain: domain_label.to_owned(),
        }),
        Err(err) => Err(AcmeError::io(lock_path, err)),
    }
}

/// Returns current UTC Unix timestamp in seconds.
#[must_use]
pub fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn run_blocking<F, T>(func: F) -> Result<T, AcmeError>
where
    F: FnOnce() -> Result<T, AcmeError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(func)
        .await
        .map_err(|err| AcmeError::BlockingTask(err.to_string()))?
}

/// Inspects `path` via `fs::symlink_metadata` (never following symlinks).
/// Returns `Ok(None)` if `NotFound`, `Err(AcmeError::SymlinkRejected)` if a symlink, or `Ok(Some(meta))`.
fn reject_if_symlink(path: &Path) -> Result<Option<fs::Metadata>, AcmeError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(AcmeError::SymlinkRejected {
                    path: path.to_path_buf(),
                })
            } else {
                Ok(Some(meta))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AcmeError::io(path, err)),
    }
}

/// Opens `path` with `O_NOFOLLOW | O_NONBLOCK`, verifies on the open FD that it is a regular file
/// (and `mode & 0o077 == 0` when `require_0600` is set), and reads up to `MAX_STORAGE_FILE_BYTES`.
fn open_storage_directory(storage_root: &Path, directory: &Path) -> Result<File, AcmeError> {
    let Some(root_lstat) = reject_if_symlink(storage_root)? else {
        return Err(AcmeError::io(
            storage_root,
            std::io::Error::new(std::io::ErrorKind::NotFound, "ACME storage root is missing"),
        ));
    };
    if !root_lstat.is_dir() {
        return Err(AcmeError::io(
            storage_root,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ACME storage root is not a directory",
            ),
        ));
    }
    let relative = directory.strip_prefix(storage_root).map_err(|_| {
        AcmeError::io(
            directory,
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "path is outside ACME storage root",
            ),
        )
    })?;
    let mut current = storage_root.to_path_buf();
    for component in relative.components() {
        if let std::path::Component::Normal(name) = component {
            current.push(name);
            let Some(meta) = reject_if_symlink(&current)? else {
                return Err(AcmeError::io(
                    &current,
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "ACME storage directory is missing",
                    ),
                ));
            };
            if !meta.is_dir() {
                return Err(AcmeError::io(
                    &current,
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "ACME storage path component is not a directory",
                    ),
                ));
            }
        } else {
            return Err(AcmeError::io(
                directory,
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "invalid ACME storage path component",
                ),
            ));
        }
    }
    let canonical_root =
        fs::canonicalize(storage_root).map_err(|err| AcmeError::io(storage_root, err))?;
    let canonical_directory =
        fs::canonicalize(directory).map_err(|err| AcmeError::io(directory, err))?;
    if !canonical_directory.starts_with(&canonical_root) {
        return Err(AcmeError::io(
            directory,
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "ACME directory escapes storage root",
            ),
        ));
    }
    let directory_meta =
        fs::metadata(&canonical_directory).map_err(|err| AcmeError::io(directory, err))?;
    let fd = rustix::fs::open(
        &canonical_directory,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|err| {
        AcmeError::io(
            directory,
            std::io::Error::from_raw_os_error(err.raw_os_error()),
        )
    })?;
    let fd_meta = fd.metadata().map_err(|err| AcmeError::io(directory, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if directory_meta.dev() != fd_meta.dev() || directory_meta.ino() != fd_meta.ino() {
            return Err(AcmeError::io(
                directory,
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "ACME directory changed during open",
                ),
            ));
        }
        if relative.as_os_str().is_empty()
            && (root_lstat.dev() != fd_meta.dev() || root_lstat.ino() != fd_meta.ino())
        {
            return Err(AcmeError::io(
                directory,
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "ACME storage root changed during open",
                ),
            ));
        }
    }
    Ok(fd)
}

fn read_regular_file_nofollow(
    storage_root: &Path,
    path: &Path,
    require_0600: bool,
) -> Result<String, AcmeError> {
    let parent = path.parent().ok_or_else(|| {
        AcmeError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent"),
        )
    })?;
    let parent_fd = open_storage_directory(storage_root, parent)?;
    let file_name = path.file_name().ok_or_else(|| {
        AcmeError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing filename"),
        )
    })?;
    let fd = rustix::fs::openat(
        &parent_fd,
        file_name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|err| {
        if err == rustix::io::Errno::LOOP {
            AcmeError::SymlinkRejected {
                path: path.to_path_buf(),
            }
        } else {
            AcmeError::io(path, std::io::Error::from_raw_os_error(err.raw_os_error()))
        }
    })?;

    let file = fd;
    let fd_meta = file.metadata().map_err(|e| AcmeError::io(path, e))?;
    if !fd_meta.is_file() {
        return Err(AcmeError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"),
        ));
    }

    #[cfg(unix)]
    if require_0600 {
        use std::os::unix::fs::PermissionsExt;
        let mode = fd_meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(AcmeError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    let _ = require_0600;

    let mut limited = file.take(MAX_STORAGE_FILE_BYTES + 1);
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| AcmeError::io(path, e))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_STORAGE_FILE_BYTES {
        return Err(AcmeError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ACME storage file exceeds 4 MiB safety limit",
            ),
        ));
    }
    String::from_utf8(buf).map_err(|e| {
        AcmeError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidData, e),
        )
    })
}

fn load_cert_from_dir_sync(
    storage_root: &Path,
    cert_dir: &Path,
    fallback_domain: Option<&str>,
) -> Result<Option<IssuedCertificate>, AcmeError> {
    let Some(dir_meta) = reject_if_symlink(cert_dir)? else {
        return Ok(None);
    };
    if !dir_meta.is_dir() {
        return Err(AcmeError::io(
            cert_dir,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "certificate path is not a directory",
            ),
        ));
    }
    let _cert_dir_fd = open_storage_directory(storage_root, cert_dir)?;

    let fullchain_path = cert_dir.join("fullchain.pem");
    let privkey_path = cert_dir.join("privkey.pem");
    let meta_path = cert_dir.join("meta.json");

    let has_fullchain = reject_if_symlink(&fullchain_path)?.is_some();
    let has_privkey = reject_if_symlink(&privkey_path)?.is_some();
    if !has_fullchain || !has_privkey {
        return Ok(None);
    }

    verify_secret_file_mode_0600(&privkey_path)?;

    let fullchain_pem = read_regular_file_nofollow(storage_root, &fullchain_path, false)?;
    let privkey_raw = read_regular_file_nofollow(storage_root, &privkey_path, true)?;
    verify_leaf_cert_matches_private_key(&fullchain_pem, &privkey_raw)?;
    let privkey_pem = SecretString::new(privkey_raw);

    if reject_if_symlink(&meta_path)?.is_some() {
        let meta_raw = read_regular_file_nofollow(storage_root, &meta_path, false)?;
        let meta: StoredCertMeta = serde_json::from_str(&meta_raw)?;
        return Ok(Some(IssuedCertificate {
            primary_domain: meta.primary_domain,
            domains: meta.domains,
            fullchain_pem,
            privkey_pem,
            issued_at_unix: meta.issued_at_unix,
            not_before_unix: meta.not_before_unix,
            not_after_unix: meta.not_after_unix,
            issuer: meta.issuer,
            key_type: meta.key_type,
        }));
    }

    // Reconstruct metadata directly from X.509 DER if meta.json is absent.
    let domain = fallback_domain
        .ok_or_else(|| AcmeError::CertParse("missing meta.json and fallback domain".to_owned()))?
        .to_owned();
    let cert = IssuedCertificate::from_pem_bundle(
        vec![domain],
        fullchain_pem,
        privkey_pem,
        "ecdsa-p256",
        current_unix_timestamp(),
    )?;
    Ok(Some(cert))
}

fn verify_leaf_cert_matches_private_key(
    fullchain_pem: &str,
    privkey_pem: &str,
) -> Result<(), AcmeError> {
    let leaf = X509::from_pem(fullchain_pem.as_bytes()).map_err(|err| {
        AcmeError::CertParse(format!(
            "failed to parse leaf X.509 certificate from PEM bundle: {err}"
        ))
    })?;
    let cert_pub = leaf.public_key().map_err(|err| {
        AcmeError::CertParse(format!(
            "failed to extract public key from leaf X.509 certificate: {err}"
        ))
    })?;
    let priv_key = PKey::private_key_from_pem(privkey_pem.as_bytes())
        .map_err(|err| AcmeError::CertParse(format!("failed to parse private key PEM: {err}")))?;
    if !cert_pub.public_eq(&priv_key) {
        return Err(AcmeError::CertParse(
            "leaf certificate public key does not match persisted private key".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_dir_0700(dir: &Path) -> Result<(), AcmeError> {
    if let Some(existing) = reject_if_symlink(dir)?
        && !existing.is_dir()
    {
        return Err(AcmeError::io(
            dir,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ACME storage directory path exists as non-directory",
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        if reject_if_symlink(dir)?.is_none() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|e| AcmeError::io(dir, e))?;
        }
        // Open the directory with O_DIRECTORY | O_NOFOLLOW and fchmod via the FD so a symlink can never be chmodded.
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(OFlag::O_DIRECTORY.bits() | OFlag::O_NOFOLLOW.bits())
            .open(dir)
            .map_err(|err| {
                if err.raw_os_error() == Some(nix::libc::ELOOP) {
                    AcmeError::SymlinkRejected {
                        path: dir.to_path_buf(),
                    }
                } else {
                    AcmeError::io(dir, err)
                }
            })?;
        dir_fd
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| AcmeError::io(dir, e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| AcmeError::io(dir, e))?;
    }
    Ok(())
}

/// Verifies via `symlink_metadata` (`NGN-SEC-070`) that a sensitive file (`privkey.pem` or
/// `account.json`) is a non-symlink regular file with no group/world permission bits set
/// (`mode & 0o077 == 0`, matching `docs/SECURITY.md` §2).
pub fn verify_secret_file_mode_0600(path: &Path) -> Result<(), AcmeError> {
    let meta = fs::symlink_metadata(path).map_err(|e| AcmeError::io(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(AcmeError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(AcmeError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "secret file path is not a regular file",
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(AcmeError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    Ok(())
}

/// Atomically writes `contents` to `target_path` by creating a sibling `.tmp.<pid>.<seq>.<nanos>`
/// file with `0600` + `O_NOFOLLOW` permissions BEFORE writing any bytes, flushing via `sync_all()`,
/// rejecting symlinks at `target_path`, and renaming over `target_path`.
fn atomic_write_0600(
    storage_root: &Path,
    target_path: &Path,
    contents: &[u8],
) -> Result<(), AcmeError> {
    let parent = target_path.parent().ok_or_else(|| {
        AcmeError::io(
            target_path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory"),
        )
    })?;
    let Some(parent_lstat) = reject_if_symlink(parent)? else {
        return Err(AcmeError::io(
            parent,
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "parent directory does not exist",
            ),
        ));
    };
    if !parent_lstat.is_dir() {
        return Err(AcmeError::io(
            parent,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "parent path is not a directory",
            ),
        ));
    }
    let Some(root_lstat) = reject_if_symlink(storage_root)? else {
        return Err(AcmeError::io(
            storage_root,
            std::io::Error::new(std::io::ErrorKind::NotFound, "ACME storage root is missing"),
        ));
    };
    if !root_lstat.is_dir() {
        return Err(AcmeError::io(
            storage_root,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ACME storage root is not a directory",
            ),
        ));
    }
    let canonical_root =
        fs::canonicalize(storage_root).map_err(|err| AcmeError::io(storage_root, err))?;
    let root_fd = rustix::fs::open(
        &canonical_root,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|err| {
        AcmeError::io(
            storage_root,
            std::io::Error::from_raw_os_error(err.raw_os_error()),
        )
    })?;
    let root_fd_meta = root_fd
        .metadata()
        .map_err(|err| AcmeError::io(storage_root, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if root_lstat.dev() != root_fd_meta.dev() || root_lstat.ino() != root_fd_meta.ino() {
            return Err(AcmeError::io(
                storage_root,
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "ACME storage root changed during open",
                ),
            ));
        }
    }
    let canonical_parent = fs::canonicalize(parent).map_err(|err| AcmeError::io(parent, err))?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(AcmeError::io(
            parent,
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "ACME storage parent escapes storage root",
            ),
        ));
    }
    let parent_meta = fs::metadata(&canonical_parent).map_err(|err| AcmeError::io(parent, err))?;
    let _ = reject_if_symlink(target_path)?;

    let parent_fd = rustix::fs::open(
        &canonical_parent,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|err| {
        AcmeError::io(
            parent,
            std::io::Error::from_raw_os_error(err.raw_os_error()),
        )
    })?;
    let opened_parent_meta = parent_fd
        .metadata()
        .map_err(|err| AcmeError::io(parent, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if parent_meta.dev() != opened_parent_meta.dev()
            || parent_meta.ino() != opened_parent_meta.ino()
        {
            return Err(AcmeError::io(
                parent,
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "ACME storage parent changed during open",
                ),
            ));
        }
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("acme_secret");

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp_name = std::ffi::OsString::from(format!(".{file_name}.tmp.{pid}.{seq}.{nanos:08x}"));
    let target_name = target_path.file_name().ok_or_else(|| {
        AcmeError::io(
            target_path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing filename"),
        )
    })?;

    let write_result = (|| -> Result<(), AcmeError> {
        let fd = rustix::fs::openat(
            &parent_fd,
            &tmp_name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .map(std::fs::File::from)
        .map_err(|err| {
            AcmeError::io(
                parent.join(&tmp_name),
                std::io::Error::from_raw_os_error(err.raw_os_error()),
            )
        })?;
        let mut file = fd;
        file.write_all(contents)
            .map_err(|e| AcmeError::io(parent.join(&tmp_name), e))?;
        file.sync_all()
            .map_err(|e| AcmeError::io(parent.join(&tmp_name), e))?;
        drop(file);

        let _ = reject_if_symlink(target_path)?;
        rustix::fs::renameat(&parent_fd, &tmp_name, &parent_fd, target_name).map_err(|err| {
            AcmeError::io(
                target_path,
                std::io::Error::from_raw_os_error(err.raw_os_error()),
            )
        })?;
        let _ = parent_fd.sync_all();
        Ok(())
    })();

    if write_result.is_err() {
        let _ = rustix::fs::unlinkat(&parent_fd, &tmp_name, rustix::fs::AtFlags::empty());
    }
    write_result
}

#[cfg(test)]
mod storage_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn atomic_secret_write_rejects_parent_symlink_escape() -> Result<(), Box<dyn std::error::Error>>
    {
        let nonce = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "nginora_acme_atomic_parent_{}_{}",
            std::process::id(),
            nonce
        ));
        let root = base.join("storage");
        let outside = base.join("outside");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(outside.join("domain"))?;
        std::os::unix::fs::symlink(&outside, root.join("certs"))?;

        let target = root.join("certs/domain/privkey.pem");
        assert!(atomic_write_0600(&root, &target, b"private-key").is_err());
        assert!(!outside.join("domain/privkey.pem").exists());
        fs::remove_dir_all(base)?;
        Ok(())
    }
}
