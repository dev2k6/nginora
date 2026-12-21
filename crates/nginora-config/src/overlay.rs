//! Deterministic `RuntimeOverlay` merging, expiration pruning, atomic `0600` persistence,
//! and `ConfigDiff` helper methods.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::include::{MAX_CONFIG_FILE_BYTES, MAX_MERGED_BLOCK_DEPTH};
use crate::units::validate_upstream_peer_addr;
use crate::{
    AccessRule, ConfigDiff, Diagnostic, DiagnosticCode, DynamicUpstreamServer, IpBanEntry,
    LocationConfig, MAX_OVERLAY_DYNAMIC_SERVERS, MAX_OVERLAY_IP_BANS, MAX_OVERLAY_SERVER_OVERRIDES,
    MAX_OVERLAY_WAF_MODE_OVERRIDES, NginoraConfig, ReloadTier, RuntimeOverlay, ServerOverrideState,
    UpstreamServerConfig, UpstreamServerOverride, WafConfig, WafMode,
};

impl ConfigDiff {
    /// Returns `true` if this change qualifies for an in-process `ArcSwap` Tier-1 Soft Reload.
    #[must_use]
    pub const fn is_tier1(&self) -> bool {
        matches!(self.tier, ReloadTier::Tier1Soft)
    }

    /// Returns `true` if this change requires a Tier-2 Graceful Upgrade.
    #[must_use]
    pub const fn is_tier2(&self) -> bool {
        matches!(self.tier, ReloadTier::Tier2Upgrade)
    }
}

impl RuntimeOverlay {
    /// Validates aggregate cardinality caps before an overlay is persisted or compiled.
    pub fn validate_limits(&self) -> Result<(), String> {
        let dynamic_count = self
            .dynamic_servers
            .values()
            .fold(0_usize, |total, list| total.saturating_add(list.len()));
        let override_count = self
            .server_overrides
            .values()
            .fold(0_usize, |total, map| total.saturating_add(map.len()));
        if self.ip_bans.len() > MAX_OVERLAY_IP_BANS {
            return Err(format!(
                "runtime overlay exceeds {MAX_OVERLAY_IP_BANS} WAF bans"
            ));
        }
        if dynamic_count > MAX_OVERLAY_DYNAMIC_SERVERS {
            return Err(format!(
                "runtime overlay exceeds {MAX_OVERLAY_DYNAMIC_SERVERS} dynamic servers"
            ));
        }
        if override_count > MAX_OVERLAY_SERVER_OVERRIDES {
            return Err(format!(
                "runtime overlay exceeds {MAX_OVERLAY_SERVER_OVERRIDES} server overrides"
            ));
        }
        if self.waf_mode_overrides.len() > MAX_OVERLAY_WAF_MODE_OVERRIDES {
            return Err(format!(
                "runtime overlay exceeds {MAX_OVERLAY_WAF_MODE_OVERRIDES} WAF mode overrides"
            ));
        }
        Ok(())
    }

    /// Removes all IP/CIDR bans whose `expires_at_unix` timestamp is `<= now_unix`, returning
    /// the number of pruned entries.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.ip_bans.len();
        self.ip_bans
            .retain(|_, entry| entry.expires_at_unix.is_none_or(|exp| exp > now_unix));
        before.saturating_sub(self.ip_bans.len())
    }

    /// Inserts or replaces a dynamic IP/CIDR ban keyed by canonical `IpNet` string.
    pub fn upsert_ip_ban(&mut self, entry: IpBanEntry) -> Result<(), String> {
        let key = entry.cidr.to_string();
        if !self.ip_bans.contains_key(&key) && self.ip_bans.len() >= MAX_OVERLAY_IP_BANS {
            return Err(format!(
                "runtime overlay exceeds {MAX_OVERLAY_IP_BANS} WAF bans"
            ));
        }
        self.ip_bans.insert(key, entry);
        Ok(())
    }

    /// Removes a dynamic IP/CIDR ban by canonical CIDR string.
    pub fn remove_ip_ban(&mut self, cidr: &str) -> bool {
        let canonical = cidr
            .parse::<ipnet::IpNet>()
            .map_or_else(|_| cidr.to_owned(), |n| n.to_string());
        self.ip_bans.remove(&canonical).is_some()
    }

    /// Sets or updates an operational override (`weight` / `active` / `drain` / `down`) for an
    /// upstream server.
    pub fn set_server_override(
        &mut self,
        upstream: impl Into<String>,
        addr: impl Into<String>,
        override_cfg: UpstreamServerOverride,
    ) -> Result<(), String> {
        let upstream = upstream.into();
        let addr = addr.into();
        let total = self
            .server_overrides
            .values()
            .fold(0_usize, |total, map| total.saturating_add(map.len()));
        if !self
            .server_overrides
            .get(&upstream)
            .is_some_and(|m| m.contains_key(&addr))
            && total >= MAX_OVERLAY_SERVER_OVERRIDES
        {
            return Err(format!(
                "runtime overlay exceeds {MAX_OVERLAY_SERVER_OVERRIDES} server overrides"
            ));
        }
        self.server_overrides
            .entry(upstream)
            .or_default()
            .insert(addr, override_cfg);
        Ok(())
    }

    /// Removes a server override for `(upstream, addr)`.
    pub fn remove_server_override(&mut self, upstream: &str, addr: &str) -> bool {
        let mut removed = false;
        let mut empty_upstream = false;
        if let Some(map) = self.server_overrides.get_mut(upstream) {
            removed = map.remove(addr).is_some();
            empty_upstream = map.is_empty();
        }
        if empty_upstream {
            let _ = self.server_overrides.remove(upstream);
        }
        removed
    }

    /// Adds or replaces a dynamically registered upstream server after validating its peer
    /// address and weight (`weight >= 1`).
    pub fn add_dynamic_server(
        &mut self,
        upstream: impl Into<String>,
        server: DynamicUpstreamServer,
    ) -> Result<(), String> {
        validate_upstream_peer_addr(&server.addr)?;
        if server.weight == 0 {
            return Err(format!(
                "dynamic server '{}' has weight 0 (expected >= 1)",
                server.addr
            ));
        }
        let upstream = upstream.into();
        let duplicate = self
            .dynamic_servers
            .get(&upstream)
            .is_some_and(|list| list.iter().any(|s| s.addr == server.addr));
        if !duplicate {
            let total = self
                .dynamic_servers
                .values()
                .fold(0_usize, |total, list| total.saturating_add(list.len()));
            if total >= MAX_OVERLAY_DYNAMIC_SERVERS {
                return Err(format!(
                    "runtime overlay exceeds {MAX_OVERLAY_DYNAMIC_SERVERS} dynamic servers"
                ));
            }
        }
        let list = self.dynamic_servers.entry(upstream).or_default();
        if let Some(existing) = list.iter_mut().find(|s| s.addr == server.addr) {
            *existing = server;
        } else {
            list.push(server);
        }
        Ok(())
    }

    /// Removes a dynamically registered upstream server by address.
    pub fn remove_dynamic_server(&mut self, upstream: &str, addr: &str) -> bool {
        let mut removed = false;
        let mut empty_upstream = false;
        if let Some(list) = self.dynamic_servers.get_mut(upstream) {
            let before = list.len();
            list.retain(|s| s.addr != addr);
            removed = list.len() < before;
            empty_upstream = list.is_empty();
        }
        if empty_upstream {
            let _ = self.dynamic_servers.remove(upstream);
        }
        removed
    }

    /// Sets an emergency WAF mode override for `scope` (`"http"`, `"server:<name>"`, or
    /// `"location:<pattern>"`).
    pub fn set_waf_mode_override(
        &mut self,
        scope: impl Into<String>,
        mode: WafMode,
    ) -> Result<(), String> {
        let scope = scope.into();
        if !self.waf_mode_overrides.contains_key(&scope)
            && self.waf_mode_overrides.len() >= MAX_OVERLAY_WAF_MODE_OVERRIDES
        {
            return Err(format!(
                "runtime overlay exceeds {MAX_OVERLAY_WAF_MODE_OVERRIDES} WAF mode overrides"
            ));
        }
        self.waf_mode_overrides.insert(scope, mode);
        Ok(())
    }

    /// Removes an emergency WAF mode override for `scope`.
    pub fn remove_waf_mode_override(&mut self, scope: &str) -> bool {
        self.waf_mode_overrides.remove(scope).is_some()
    }

    /// Deterministically merges this [`RuntimeOverlay`] onto `base` (`BaseConfig ⊕ RuntimeOverlay`),
    /// ignoring any IP bans expired at `now_unix`.
    #[must_use]
    pub fn apply(&self, base: &NginoraConfig, now_unix: u64) -> NginoraConfig {
        if self.is_empty() {
            return base.clone();
        }

        let mut merged = base.clone();

        // 1. Prepend unexpired dynamic IP/CIDR bans to global `http.access_rules`
        let mut ban_rules: Vec<AccessRule> = self
            .ip_bans
            .values()
            .filter(|entry| entry.expires_at_unix.is_none_or(|exp| exp > now_unix))
            .map(|entry| AccessRule::Deny(entry.cidr.to_string()))
            .collect();
        if !ban_rules.is_empty() {
            ban_rules.extend(merged.http.access_rules);
            merged.http.access_rules = ban_rules;
        }

        // 2. Apply dynamic upstream servers first so overrides can also target dynamic servers
        for (upstream_name, dyn_servers) in &self.dynamic_servers {
            if let Some(up) = merged.http.upstreams.get_mut(upstream_name) {
                for dyn_srv in dyn_servers {
                    if dyn_srv.weight == 0 || validate_upstream_peer_addr(&dyn_srv.addr).is_err() {
                        continue;
                    }
                    if let Some(existing) = up.servers.iter_mut().find(|s| s.addr == dyn_srv.addr) {
                        existing.weight = dyn_srv.weight;
                        existing.backup = dyn_srv.backup;
                    } else {
                        up.servers.push(UpstreamServerConfig {
                            addr: dyn_srv.addr.clone(),
                            weight: dyn_srv.weight,
                            backup: dyn_srv.backup,
                            ..UpstreamServerConfig::default()
                        });
                    }
                }
            }
        }

        // 3. Apply upstream server weight & state overrides
        for (upstream_name, overrides) in &self.server_overrides {
            if let Some(up) = merged.http.upstreams.get_mut(upstream_name) {
                for srv in &mut up.servers {
                    if let Some(ov) = overrides.get(&srv.addr) {
                        if let Some(w) = ov.weight {
                            srv.weight = w;
                        }
                        match ov.state {
                            ServerOverrideState::Active => srv.down = false,
                            ServerOverrideState::Down | ServerOverrideState::Drain => {
                                // Note: `nginora-proxy` checks `RuntimeOverlay::server_overrides`
                                // directly to distinguish graceful `Drain` from immediate `Down`;
                                // in flattened IR `Down` marks `srv.down = true`.
                                if ov.state == ServerOverrideState::Down {
                                    srv.down = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Apply emergency WAF mode overrides in strict 4-tier specificity order
        // (`NGN-SEC-023`, `NGN-SEC-059`):
        //   Tier 1: "http"
        //   Tier 2: "server:<host>"
        //   Tier 3: "location:<pattern>"
        //   Tier 4: "server:<host>:location:<pattern>"
        if let Some(&http_mode) = self.waf_mode_overrides.get("http") {
            let http_waf = merged.http.waf.get_or_insert_with(WafConfig::default);
            http_waf.mode = http_mode;
            http_waf.mode_explicit = true;
            for srv in &mut merged.http.servers {
                let srv_explicit = srv.waf.as_ref().is_some_and(|w| w.mode_explicit);
                if !srv_explicit {
                    srv.waf.get_or_insert_with(WafConfig::default).mode = http_mode;
                    propagate_waf_mode_to_non_explicit(&mut srv.locations, http_mode);
                }
            }
        }

        // Tier 2: "server:<host>" (without ":location:")
        for (scope, &mode) in &self.waf_mode_overrides {
            if let Some(srv_name) = scope.strip_prefix("server:")
                && !srv_name.contains(":location:")
            {
                for srv in &mut merged.http.servers {
                    if srv
                        .server_names
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(srv_name))
                    {
                        let sw = srv.waf.get_or_insert_with(WafConfig::default);
                        sw.mode = mode;
                        sw.mode_explicit = true;
                        propagate_waf_mode_to_non_explicit(&mut srv.locations, mode);
                    }
                }
            }
        }

        // Tier 3: "location:<pattern>"
        for (scope, &mode) in &self.waf_mode_overrides {
            if let Some(loc_pat) = scope.strip_prefix("location:") {
                for srv in &mut merged.http.servers {
                    apply_waf_mode_matching_location(&mut srv.locations, loc_pat, mode);
                }
            }
        }

        // Tier 4: "server:<host>:location:<pattern>"
        for (scope, &mode) in &self.waf_mode_overrides {
            if let Some(rest) = scope.strip_prefix("server:")
                && let Some((sname, loc_pat)) = rest.split_once(":location:")
            {
                for srv in &mut merged.http.servers {
                    if srv
                        .server_names
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(sname))
                    {
                        apply_waf_mode_matching_location(&mut srv.locations, loc_pat, mode);
                    }
                }
            }
        }

        merged
    }

    /// Atomically persists this [`RuntimeOverlay`] to `path` with strict `0600` permissions,
    /// CSPRNG temporary filename, `O_CREAT | O_EXCL | O_NOFOLLOW`, and symlink rejection (`NGN-SEC-031`).
    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        self.validate_limits()
            .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?;
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "runtime overlay path must include a valid UTF-8 filename",
            ));
        };

        let parent_dir: PathBuf = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => {
                ensure_secure_parent_dir(p)?;
                p.to_path_buf()
            }
            _ => PathBuf::from("."),
        };

        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing to overwrite symlink at runtime overlay path '{}'",
                            path.display()
                        ),
                    ));
                }
                if !meta.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "runtime overlay target '{}' is not a regular file",
                            path.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let json = serde_json::to_vec_pretty(self)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

        let mut rand_bytes = [0_u8; 16];
        getrandom::fill(&mut rand_bytes)
            .map_err(|err| std::io::Error::other(format!("CSPRNG failure: {err}")))?;
        let mut rand_hex = String::with_capacity(32);
        for b in rand_bytes {
            let _ = write!(rand_hex, "{b:02x}");
        }
        let tmp_path = parent_dir.join(format!(
            ".{file_name}.tmp.{}.{rand_hex}",
            std::process::id()
        ));

        let write_res = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(nix::libc::O_NOFOLLOW)
                    .open(&tmp_path)?
            };
            #[cfg(not(unix))]
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }

            file.write_all(&json)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        #[cfg(unix)]
        if let Ok(dir_fd) = std::fs::File::open(&parent_dir) {
            let _ = dir_fd.sync_all();
        }

        Ok(())
    }

    /// Loads a persisted [`RuntimeOverlay`] JSON file from disk, rejecting symlinks, non-regular
    /// files, group/world-accessible file modes (`mode & 0o077 != 0`), and oversized payloads (`NGN-SEC-031`).
    pub fn load_from_file(path: &Path) -> Result<Self, Diagnostic> {
        let lmeta = std::fs::symlink_metadata(path).map_err(|err| {
            Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "failed to inspect runtime overlay file '{}': {err}",
                    path.display()
                ),
                None,
                None,
            )
        })?;

        if lmeta.file_type().is_symlink() {
            return Err(Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "refusing to load runtime overlay from symlink '{}'",
                    path.display()
                ),
                None,
                None,
            ));
        }
        if !lmeta.is_file() {
            return Err(Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "runtime overlay path '{}' is not a regular file",
                    path.display()
                ),
                None,
                None,
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = lmeta.mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "runtime overlay file '{}' has insecure permissions {:04o} (expected 0600)",
                        path.display(),
                        mode
                    ),
                    None,
                    Some("restrict runtime overlay file permissions to 0600".to_owned()),
                ));
            }
        }

        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                .open(path)
        };
        #[cfg(not(unix))]
        let file = std::fs::File::open(path);

        let file = file.map_err(|err| {
            Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "failed to open runtime overlay file '{}': {err}",
                    path.display()
                ),
                None,
                None,
            )
        })?;

        let fmeta = file.metadata().map_err(|err| {
            Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "failed to stat open runtime overlay file '{}': {err}",
                    path.display()
                ),
                None,
                None,
            )
        })?;
        if !fmeta.is_file() {
            return Err(Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "runtime overlay path '{}' is not a regular file",
                    path.display()
                ),
                None,
                None,
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = fmeta.mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "runtime overlay file '{}' has insecure permissions {:04o} (expected 0600)",
                        path.display(),
                        mode
                    ),
                    None,
                    Some("restrict runtime overlay file permissions to 0600".to_owned()),
                ));
            }
        }
        if fmeta.len() > MAX_CONFIG_FILE_BYTES {
            return Err(Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "runtime overlay file '{}' exceeds maximum size limit of {MAX_CONFIG_FILE_BYTES} bytes",
                    path.display()
                ),
                None,
                None,
            ));
        }

        let cap = usize::try_from(fmeta.len()).unwrap_or(0).min(1024 * 1024);
        let mut bytes = Vec::with_capacity(cap);
        file.take(MAX_CONFIG_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| {
                Diagnostic::error(
                    DiagnosticCode::E0004,
                    format!(
                        "failed to read runtime overlay file '{}': {err}",
                        path.display()
                    ),
                    None,
                    None,
                )
            })?;
        if (bytes.len() as u64) > MAX_CONFIG_FILE_BYTES {
            return Err(Diagnostic::error(
                DiagnosticCode::E0004,
                format!(
                    "runtime overlay file '{}' exceeds maximum size limit of {MAX_CONFIG_FILE_BYTES} bytes",
                    path.display()
                ),
                None,
                None,
            ));
        }

        let overlay: Self = serde_json::from_slice(&bytes).map_err(|err| {
            Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "invalid runtime overlay JSON in '{}': {err}",
                    path.display()
                ),
                None,
                None,
            )
        })?;

        overlay
            .validate_limits()
            .map_err(|msg| Diagnostic::error(DiagnosticCode::E0103, msg, None, None))?;

        for (up_name, servers) in &overlay.dynamic_servers {
            for srv in servers {
                if let Err(msg) = validate_upstream_peer_addr(&srv.addr) {
                    return Err(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("invalid dynamic server in upstream '{up_name}': {msg}"),
                        None,
                        None,
                    ));
                }
                if srv.weight == 0 {
                    return Err(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "dynamic server '{}' in upstream '{up_name}' has weight 0 (expected >= 1)",
                            srv.addr
                        ),
                        None,
                        None,
                    ));
                }
            }
        }

        Ok(overlay)
    }
}

fn ensure_secure_parent_dir(parent: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "runtime overlay parent '{}' is a symlink or not a directory",
                        parent.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o750)
                    .create(parent)?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(parent)?;
            }
            let meta = std::fs::symlink_metadata(parent)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "runtime overlay parent '{}' is a symlink or not a directory",
                        parent.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn propagate_waf_mode_to_non_explicit(locations: &mut [LocationConfig], mode: WafMode) {
    let mut stack: Vec<(&mut [LocationConfig], usize)> = vec![(locations, 0)];
    while let Some((locs, depth)) = stack.pop() {
        for loc in locs {
            let loc_explicit = loc.waf.as_ref().is_some_and(|w| w.mode_explicit);
            if !loc_explicit {
                loc.waf.get_or_insert_with(WafConfig::default).mode = mode;
                if depth < MAX_MERGED_BLOCK_DEPTH && !loc.nested_locations.is_empty() {
                    stack.push((loc.nested_locations.as_mut_slice(), depth.saturating_add(1)));
                }
            }
        }
    }
}

fn apply_waf_mode_matching_location(
    locations: &mut [LocationConfig],
    pattern: &str,
    mode: WafMode,
) {
    let mut stack: Vec<(&mut [LocationConfig], usize)> = vec![(locations, 0)];
    while let Some((locs, depth)) = stack.pop() {
        for loc in locs {
            if loc.pattern == pattern {
                let lw = loc.waf.get_or_insert_with(WafConfig::default);
                lw.mode = mode;
                lw.mode_explicit = true;
                if depth < MAX_MERGED_BLOCK_DEPTH && !loc.nested_locations.is_empty() {
                    propagate_waf_mode_to_non_explicit(&mut loc.nested_locations, mode);
                }
            } else if depth < MAX_MERGED_BLOCK_DEPTH && !loc.nested_locations.is_empty() {
                stack.push((loc.nested_locations.as_mut_slice(), depth.saturating_add(1)));
            }
        }
    }
}
