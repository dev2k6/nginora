//! Parser and built-in registry for intentional differential divergences between Nginora and
//! official `nginx:stable` (`docs/TESTING_STRATEGY.md` §4.1, `AGENTS.md` §2.7).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ConformanceError;

/// Canonical built-in allowlist matching `SPECS.md` and `docs/TESTING_STRATEGY.md` §4.1.
pub const BUILTIN_ALLOWLIST_TOML: &str = r#"
[[allowlist]]
suite = "headers-inherit"
case_id = "add-header-inherit-merges-parent"
reason = "Nginora extension `add_header ... inherit;` intentionally appends to parent headers instead of wiping them."
spec_ref = "docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md#3-context-hierarchy--inheritance-rules"

[[allowlist]]
suite = "headers-safe-if-and-nginora-inherit"
case_id = "safe-if-preserves-location-proxy-pass-and-headers"
reason = "Nginora intentionally fixes Nginx's 'If is Evil' implicit pseudo-location bug so `if` predicates inside `location` preserve `proxy_pass` and parent headers."
spec_ref = "SPECS.md (G7) & docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md#45-safe-if-semantics"

[[allowlist]]
suite = "safe-if-semantics"
case_id = "*"
reason = "Nginora intentionally fixes Nginx's 'If is Evil' implicit pseudo-location bug inside `location` blocks."
spec_ref = "SPECS.md (G7) & docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md#45-safe-if-semantics"

[[allowlist]]
suite = "ws-upgrade-cve-2026-2833"
case_id = "*"
reason = "Nginora strictly enforces CVE-2026-2833 protection: connection upgrade tunneling occurs only after upstream 101 Switching Protocols."
spec_ref = "AGENTS.md#2-non-negotiable-engineering-invariants (6)"

[[allowlist]]
suite = "autoindex-bounds"
case_id = "entry-limit"
reason = "NGN-SEC-076 caps autoindex enumeration at 4,096 visible entries to bound memory and CPU on adversarially large directories."
spec_ref = "SPECS.md#intentional-security-divergences-from-stock-nginx-agentsmd-invariant-7"
"#;

/// Single documented divergence entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEntry {
    /// Suite name (`suite:` in YAML).
    pub suite: String,
    /// Case ID (`id:` in YAML), or `"*"` to allowlist an entire suite.
    pub case_id: String,
    /// Engineering rationale for diverging from Nginx OSS.
    pub reason: String,
    /// Link/section in `SPECS.md` or `docs/` documenting the divergence.
    pub spec_ref: String,
}

/// Indexed differential testing allowlist keyed by `(suite, case_id)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DifferentialAllowlist {
    entries: BTreeMap<(String, String), AllowlistEntry>,
}

impl DifferentialAllowlist {
    /// Returns the built-in canonical [`DifferentialAllowlist`] from `SPECS.md` and
    /// `docs/TESTING_STRATEGY.md`.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError::AllowlistParse`] only if the embedded constant is malformed.
    pub fn builtin() -> Result<Self, ConformanceError> {
        Self::from_toml_str(BUILTIN_ALLOWLIST_TOML, Path::new("<builtin-allowlist>"))
    }

    /// Loads [`Self::builtin`] and merges any optional workspace allowlist files
    /// (`tests/differential/allowlist.toml` or `tests/conformance/allowlist.toml`) if present.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError`] if an on-disk allowlist file exists and fails parsing.
    pub fn load_workspace(workspace_root: &Path) -> Result<Self, ConformanceError> {
        let mut base = Self::builtin()?;
        for rel in [
            "tests/differential/allowlist.toml",
            "tests/conformance/allowlist.toml",
        ] {
            let candidate = workspace_root.join(rel);
            if candidate.is_file() {
                let extra = Self::load_from_path(&candidate)?;
                base.merge(extra);
            }
        }
        Ok(base)
    }

    /// Merges entries from `other` into `self`.
    pub fn merge(&mut self, other: Self) {
        for (key, val) in other.entries {
            self.entries.insert(key, val);
        }
    }

    /// Inserts a single [`AllowlistEntry`] programmatically.
    pub fn insert(&mut self, entry: AllowlistEntry) {
        self.entries
            .insert((entry.suite.clone(), entry.case_id.clone()), entry);
    }

    /// Parses an `allowlist.toml` file supporting `[[allowlist]]` array-of-tables blocks.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError::AllowlistParse`] on malformed syntax or missing fields.
    pub fn from_toml_str(input: &str, origin: &Path) -> Result<Self, ConformanceError> {
        let mut entries = BTreeMap::new();
        let mut current: Option<(usize, BTreeMap<String, String>)> = None;

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let trimmed = strip_toml_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }

            if trimmed == "[[allowlist]]" {
                if let Some((start_line, map)) = current.take() {
                    let entry = build_entry(map, origin, start_line)?;
                    entries.insert((entry.suite.clone(), entry.case_id.clone()), entry);
                }
                current = Some((line_no, BTreeMap::new()));
                continue;
            }

            let Some((_, ref mut map)) = current else {
                return Err(ConformanceError::AllowlistParse {
                    path: origin.to_path_buf(),
                    line: line_no,
                    detail: format!("expected `[[allowlist]]` header before `{trimmed}`"),
                });
            };

            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                return Err(ConformanceError::AllowlistParse {
                    path: origin.to_path_buf(),
                    line: line_no,
                    detail: format!("expected `key = \"value\"`, found `{trimmed}`"),
                });
            };

            let key = raw_key.trim().to_owned();
            let val = parse_toml_string(raw_val.trim(), origin, line_no)?;
            map.insert(key, val);
        }

        if let Some((start_line, map)) = current.take() {
            let entry = build_entry(map, origin, start_line)?;
            entries.insert((entry.suite.clone(), entry.case_id.clone()), entry);
        }

        Ok(Self { entries })
    }

    /// Loads an `allowlist.toml` file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError::Io`] or [`ConformanceError::AllowlistParse`].
    pub fn load_from_path(path: &Path) -> Result<Self, ConformanceError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content, path)
    }

    /// Looks up whether `(suite, case_id)` (or `(suite, "*")`) is an approved divergence.
    #[must_use]
    pub fn find(&self, suite: &str, case_id: &str) -> Option<&AllowlistEntry> {
        self.entries
            .get(&(suite.to_owned(), case_id.to_owned()))
            .or_else(|| self.entries.get(&(suite.to_owned(), "*".to_owned())))
    }

    /// Returns the total number of registered divergence rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero divergence rules are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch == '#' && !in_quotes {
            return line.get(..byte_idx).unwrap_or(line);
        }
    }
    line
}

fn parse_toml_string(raw: &str, origin: &Path, line: usize) -> Result<String, ConformanceError> {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(ConformanceError::AllowlistParse {
            path: origin.to_path_buf(),
            line,
            detail: format!("value must be a double-quoted TOML string, got `{raw}`"),
        });
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn build_entry(
    mut map: BTreeMap<String, String>,
    origin: &Path,
    line: usize,
) -> Result<AllowlistEntry, ConformanceError> {
    let mut take_required = |field: &str| -> Result<String, ConformanceError> {
        match map.remove(field) {
            Some(v) if !v.trim().is_empty() => Ok(v),
            _ => Err(ConformanceError::AllowlistParse {
                path: origin.to_path_buf(),
                line,
                detail: format!("`[[allowlist]]` entry missing required non-empty `{field}`"),
            }),
        }
    };

    Ok(AllowlistEntry {
        suite: take_required("suite")?,
        case_id: take_required("case_id")?,
        reason: take_required("reason")?,
        spec_ref: take_required("spec_ref")?,
    })
}
