//! 5-tier hybrid Nginx + Radix Trie + `matchit` `location` router (`LocationRouter`).
//!
//! Preserves 100% Nginx `location` matching precedence (`docs/ROUTING_AND_PROXY_ENGINE.md` §1.2):
//! 1. Exact match (`location = /path`) via `AHashMap` ($O(k)$, zero alloc) -> stop immediately.
//! 2. Longest prefix match (`location /prefix` and `location ^~ /prefix`) via compressed `PrefixRadixTrie` ($O(k)$, zero alloc).
//! 3. Preferential prefix short-circuit (`^~`): if `best_prefix` has `^~`, stop immediately (skip regexes & `matchit`).
//! 4. Optional Nginora API Gateway extension (`location ~matchit /v1/users/{id}`) via `matchit::Router`.
//! 5. Declaration-ordered regular expressions (`~` case-sensitive, `~*` case-insensitive) via unified `RegexSet` (zero alloc when no captures).
//! 6. Fallback to `best_prefix`, or `None` (`404 Not Found`).
//!
//! Also supports `@named` internal locations and recursive nested child `location` blocks.

use ahash::AHashMap;
use nginora_config::{LocationConfig, LocationModifier};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::{
    LocationId, MAX_REGEX_DFA_SIZE_LIMIT, MAX_REGEX_SET_DFA_SIZE_LIMIT, MAX_REGEX_SET_SIZE_LIMIT,
    MAX_REGEX_SIZE_LIMIT, RouterError,
};

/// Which precedence tier selected a winning `location`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationMatchTier {
    /// Step 1: Exact match (`location = /path`).
    Exact,
    /// Step 3: Preferential prefix match (`location ^~ /prefix`) skipping regexes.
    PreferentialPrefix,
    /// Nginora extension: Parameterized API Gateway route (`location ~matchit /v1/{id}`).
    Matchit,
    /// Step 4: Declaration-ordered regular expression (`location ~` or `location ~*`).
    Regex,
    /// Step 5: Longest standard prefix fallback (`location /prefix`).
    Prefix,
    /// Internal named location lookup (`location @name`).
    Named,
}

/// Metadata stored per compiled [`LocationId`] (indexed by dense `u32` ID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledLocationMeta {
    /// Dense location identifier.
    pub id: LocationId,
    /// Matching modifier.
    pub modifier: LocationModifier,
    /// Configured pattern or path string.
    pub pattern: Box<str>,
    /// Whether `internal;` restricts this location to internal redirects only.
    pub internal: bool,
    /// Parent location ID if this is a nested `location`.
    pub parent: Option<LocationId>,
}

/// Result of matching a normalized `$uri` against a [`LocationRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationMatch {
    /// Winning dense [`LocationId`].
    pub location_id: LocationId,
    /// Precedence tier that selected this location.
    pub tier: LocationMatchTier,
    /// Configured location modifier.
    pub modifier: LocationModifier,
    /// Configured location pattern.
    pub pattern: Box<str>,
    /// Numbered regex captures (`$1`..`$9`), empty unless a capturing regex location matched.
    pub captures: SmallVec<[Box<str>; 4]>,
    /// Named regex captures (`(?<name>...)`), empty unless present.
    pub named_captures: SmallVec<[(Box<str>, Box<str>); 2]>,
    /// Parameterized `matchit` route parameters (`$route_param_<name>`).
    pub route_params: SmallVec<[(Box<str>, Box<str>); 4]>,
}

/// Zero-allocation fast-path location lookup result (for plain exact/prefix/`^~`/non-capturing regex).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastLocationMatch {
    /// Winning dense [`LocationId`].
    pub location_id: LocationId,
    /// Precedence tier that won.
    pub tier: LocationMatchTier,
    /// Whether captures or `matchit` params must be extracted via the full path.
    pub needs_param_extraction: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrefixEntry {
    location_id: LocationId,
    preferential: bool,
}

#[derive(Debug, Clone)]
struct PrefixRadixNode {
    prefix: Box<[u8]>,
    value: Option<PrefixEntry>,
    children: Box<[PrefixRadixNode]>,
}

impl PrefixRadixNode {
    fn find_child(&self, first_byte: u8) -> Option<&Self> {
        let idx = self
            .children
            .binary_search_by(|c| c.prefix.first().copied().cmp(&Some(first_byte)))
            .ok()?;
        self.children.get(idx)
    }
}

/// Mutable builder for [`PrefixRadixTrie`] that compacts shared prefixes into a compressed radix tree.
#[derive(Debug, Default)]
struct PrefixRadixBuilder {
    prefix: Vec<u8>,
    value: Option<PrefixEntry>,
    children: Vec<PrefixRadixBuilder>,
}

impl PrefixRadixBuilder {
    fn insert(&mut self, key: &[u8], entry: PrefixEntry) {
        if key.is_empty() {
            if self.value.is_none() {
                self.value = Some(entry);
            }
            return;
        }

        let Some(&first_byte) = key.first() else {
            return;
        };

        // Find existing child starting with `first_byte`.
        let child_pos = self
            .children
            .iter()
            .position(|c| c.prefix.first() == Some(&first_byte));

        let Some(pos) = child_pos else {
            self.children.push(PrefixRadixBuilder {
                prefix: key.to_vec(),
                value: Some(entry),
                children: Vec::new(),
            });
            return;
        };

        let Some(child) = self.children.get_mut(pos) else {
            return;
        };

        let common = common_prefix_len(&child.prefix, key);
        if common == child.prefix.len() {
            // `key` starts with entire `child.prefix` -> descend.
            if let Some(rest) = key.get(common..) {
                child.insert(rest, entry);
            }
        } else {
            // Split `child` at `common`.
            let old_suffix = child.prefix.get(common..).unwrap_or_default().to_vec();
            let old_value = child.value.take();
            let old_children = std::mem::take(&mut child.children);

            child.prefix.truncate(common);
            let moved_old = PrefixRadixBuilder {
                prefix: old_suffix,
                value: old_value,
                children: old_children,
            };
            child.children.push(moved_old);

            if common == key.len() {
                child.value = Some(entry);
            } else if let Some(new_suffix) = key.get(common..) {
                child.children.push(PrefixRadixBuilder {
                    prefix: new_suffix.to_vec(),
                    value: Some(entry),
                    children: Vec::new(),
                });
            }
        }
    }

    fn build(mut self) -> PrefixRadixNode {
        self.children
            .sort_by(|a, b| a.prefix.first().cmp(&b.prefix.first()));
        let children = self
            .children
            .into_iter()
            .map(Self::build)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        PrefixRadixNode {
            prefix: self.prefix.into_boxed_slice(),
            value: self.value,
            children,
        }
    }
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// Immutable compressed Prefix Radix Trie for $O(k)$ zero-allocation longest-prefix lookup.
#[derive(Debug, Clone)]
struct PrefixRadixTrie {
    root: PrefixRadixNode,
}

impl PrefixRadixTrie {
    fn longest_prefix(&self, uri: &[u8]) -> Option<PrefixEntry> {
        let mut node = &self.root;
        let mut remaining = uri;
        let mut best = node.value;

        while let Some(&first) = remaining.first() {
            let Some(child) = node.find_child(first) else {
                break;
            };
            if !remaining.starts_with(&child.prefix) {
                break;
            }
            let Some(next_rem) = remaining.get(child.prefix.len()..) else {
                break;
            };
            remaining = next_rem;
            if child.value.is_some() {
                best = child.value;
            }
            node = child;
        }

        best
    }
}

#[derive(Debug, Clone)]
struct CompiledLocationRegex {
    location_id: LocationId,
    regex: Regex,
    has_captures: bool,
    named_groups: Box<[(usize, Box<str>)]>,
}

/// One level of compiled location routing (root of a `server {}` or nested child scope).
#[derive(Debug, Clone)]
struct LocationScope {
    exact: AHashMap<Box<str>, LocationId>,
    prefix_trie: PrefixRadixTrie,
    matchit_router: Option<matchit::Router<LocationId>>,
    regex_set: Option<RegexSet>,
    regex_locations: Box<[CompiledLocationRegex]>,
    named: AHashMap<Box<str>, LocationId>,
    nested: AHashMap<LocationId, LocationScope>,
}

/// Immutable per-server 5-tier hybrid `location` router.
#[derive(Debug, Clone)]
pub struct LocationRouter {
    root: LocationScope,
    /// Flat dense metadata slice indexed by `LocationId.0`.
    locations: Box<[CompiledLocationMeta]>,
}

impl LocationRouter {
    /// Compiles a `server {}`'s `location` blocks (including nested and `@named` locations)
    /// into an immutable [`LocationRouter`].
    pub fn compile(configs: &[LocationConfig]) -> Result<Self, RouterError> {
        let mut all_meta: Vec<CompiledLocationMeta> = Vec::new();
        let root = compile_scope(configs, None, &mut all_meta)?;
        Ok(Self {
            root,
            locations: all_meta.into_boxed_slice(),
        })
    }

    /// Looks up metadata for a compiled [`LocationId`] in $O(1)$ time.
    #[must_use]
    pub fn meta(&self, id: LocationId) -> Option<&CompiledLocationMeta> {
        self.locations.get(id.0 as usize)
    }

    /// Returns all compiled location metadata entries in dense ID order.
    #[must_use]
    pub fn all_locations(&self) -> &[CompiledLocationMeta] {
        &self.locations
    }

    /// Zero-allocation fast-path location lookup for normalized `$uri`.
    ///
    /// Performs **0 heap allocations** for exact, prefix, `^~`, and non-capturing `RegexSet` matches.
    #[must_use]
    pub fn match_location_fast(&self, uri: &str) -> Option<FastLocationMatch> {
        self.resolve_scope_fast(&self.root, uri)
            .map(|res| match res {
                ScopeResolutionFast::Final(m) | ScopeResolutionFast::PrefixFallback(m) => m,
            })
    }

    /// Full location lookup returning [`LocationMatch`] with regex captures and `matchit` params.
    #[must_use]
    pub fn match_location(&self, uri: &str) -> Option<LocationMatch> {
        self.resolve_scope_full(&self.root, uri)
            .map(|res| match res {
                ScopeResolutionFull::Final(m) | ScopeResolutionFull::PrefixFallback(m) => m,
            })
    }

    /// Looks up a named internal location (`location @fallback`) by name (with or without `@`).
    #[must_use]
    pub fn match_named(&self, name: &str) -> Option<LocationMatch> {
        let normalized = name.strip_prefix('@').unwrap_or(name);
        let id = *self.root.named.get(normalized)?;
        let meta = self.meta(id)?;
        Some(LocationMatch {
            location_id: id,
            tier: LocationMatchTier::Named,
            modifier: meta.modifier,
            pattern: meta.pattern.clone(),
            captures: SmallVec::new(),
            named_captures: SmallVec::new(),
            route_params: SmallVec::new(),
        })
    }

    fn resolve_scope_fast(&self, scope: &LocationScope, uri: &str) -> Option<ScopeResolutionFast> {
        // Step 1: Exact match (`=`) -> stop immediately.
        if let Some(&id) = scope.exact.get(uri) {
            return Some(ScopeResolutionFast::Final(FastLocationMatch {
                location_id: id,
                tier: LocationMatchTier::Exact,
                needs_param_extraction: false,
            }));
        }

        // Step 2: Longest prefix match (`/` and `^~`).
        let best_prefix = scope.prefix_trie.longest_prefix(uri.as_bytes());
        let mut prefix_fallback: Option<FastLocationMatch> = None;

        if let Some(pref) = best_prefix {
            // Step 3: Preferential prefix short-circuit (`^~`) -> skip regex & matchit!
            if pref.preferential {
                let candidate = FastLocationMatch {
                    location_id: pref.location_id,
                    tier: LocationMatchTier::PreferentialPrefix,
                    needs_param_extraction: false,
                };
                return Some(ScopeResolutionFast::Final(
                    self.descend_nested_fast(scope, candidate, uri),
                ));
            }

            // Non-`^~` prefix: if it has nested child locations, evaluate the nested scope FIRST
            // (so nested exact / `^~` / `~matchit` / regex children win before current-scope
            // regexes, matching Nginx `ngx_http_core_find_location`).
            let parent_candidate = FastLocationMatch {
                location_id: pref.location_id,
                tier: LocationMatchTier::Prefix,
                needs_param_extraction: false,
            };
            if let Some(child_scope) = scope.nested.get(&pref.location_id) {
                match self.resolve_scope_fast(child_scope, uri) {
                    Some(ScopeResolutionFast::Final(m)) => {
                        return Some(ScopeResolutionFast::Final(m));
                    }
                    Some(ScopeResolutionFast::PrefixFallback(m)) => {
                        prefix_fallback = Some(m);
                    }
                    None => {
                        prefix_fallback = Some(parent_candidate);
                    }
                }
            } else {
                prefix_fallback = Some(parent_candidate);
            }
        }

        // Step 3.5: Optional Nginora parameterized API Gateway route (`~matchit`).
        if let Some(ref router) = scope.matchit_router
            && let Ok(matched) = router.at(uri)
        {
            let id = *matched.value;
            let has_params = matched.params.iter().next().is_some();
            let candidate = FastLocationMatch {
                location_id: id,
                tier: LocationMatchTier::Matchit,
                needs_param_extraction: has_params,
            };
            return Some(ScopeResolutionFast::Final(
                self.descend_nested_fast(scope, candidate, uri),
            ));
        }

        // Step 4: Declaration-ordered regular expressions (`~` and `~*`).
        if let Some(ref set) = scope.regex_set
            && let Some(idx) = set.matches(uri).iter().next()
            && let Some(compiled) = scope.regex_locations.get(idx)
        {
            let candidate = FastLocationMatch {
                location_id: compiled.location_id,
                tier: LocationMatchTier::Regex,
                needs_param_extraction: compiled.has_captures,
            };
            return Some(ScopeResolutionFast::Final(
                self.descend_nested_fast(scope, candidate, uri),
            ));
        }

        // Step 5: Fallback to deepest matched standard prefix.
        prefix_fallback.map(ScopeResolutionFast::PrefixFallback)
    }

    fn descend_nested_fast(
        &self,
        scope: &LocationScope,
        parent_match: FastLocationMatch,
        uri: &str,
    ) -> FastLocationMatch {
        if let Some(child_scope) = scope.nested.get(&parent_match.location_id)
            && let Some(res) = self.resolve_scope_fast(child_scope, uri)
        {
            return match res {
                ScopeResolutionFast::Final(m) | ScopeResolutionFast::PrefixFallback(m) => m,
            };
        }
        parent_match
    }

    fn resolve_scope_full(&self, scope: &LocationScope, uri: &str) -> Option<ScopeResolutionFull> {
        // Step 1: Exact match (`=`).
        if let Some(&id) = scope.exact.get(uri) {
            return self
                .build_plain_match(id, LocationMatchTier::Exact)
                .map(ScopeResolutionFull::Final);
        }

        // Step 2: Longest prefix match.
        let best_prefix = scope.prefix_trie.longest_prefix(uri.as_bytes());
        let mut prefix_fallback: Option<LocationMatch> = None;

        if let Some(pref) = best_prefix {
            // Step 3: Preferential prefix short-circuit (`^~`).
            if pref.preferential {
                let candidate = self
                    .build_plain_match(pref.location_id, LocationMatchTier::PreferentialPrefix)?;
                return Some(ScopeResolutionFull::Final(
                    self.descend_nested_full(scope, candidate, uri),
                ));
            }

            // Non-`^~` prefix: evaluate nested scope before current-scope regex/`~matchit`
            // (matching Nginx `ngx_http_core_find_location`).
            let parent_candidate =
                self.build_plain_match(pref.location_id, LocationMatchTier::Prefix)?;
            if let Some(child_scope) = scope.nested.get(&pref.location_id) {
                match self.resolve_scope_full(child_scope, uri) {
                    Some(ScopeResolutionFull::Final(m)) => {
                        return Some(ScopeResolutionFull::Final(m));
                    }
                    Some(ScopeResolutionFull::PrefixFallback(m)) => {
                        prefix_fallback = Some(m);
                    }
                    None => {
                        prefix_fallback = Some(parent_candidate);
                    }
                }
            } else {
                prefix_fallback = Some(parent_candidate);
            }
        }

        // Step 3.5: Parameterized `~matchit` route.
        if let Some(ref router) = scope.matchit_router
            && let Ok(matched) = router.at(uri)
        {
            let id = *matched.value;
            let meta = self.meta(id)?;
            let mut route_params = SmallVec::new();
            for (k, v) in matched.params.iter() {
                route_params.push((k.into(), v.into()));
            }
            let candidate = LocationMatch {
                location_id: id,
                tier: LocationMatchTier::Matchit,
                modifier: meta.modifier,
                pattern: meta.pattern.clone(),
                captures: SmallVec::new(),
                named_captures: SmallVec::new(),
                route_params,
            };
            return Some(ScopeResolutionFull::Final(
                self.descend_nested_full(scope, candidate, uri),
            ));
        }

        // Step 4: Declaration-ordered regular expressions (`~` / `~*`).
        if let Some(ref set) = scope.regex_set
            && let Some(idx) = set.matches(uri).iter().next()
            && let Some(compiled) = scope.regex_locations.get(idx)
        {
            let meta = self.meta(compiled.location_id)?;
            let mut captures = SmallVec::new();
            let mut named_captures = SmallVec::new();
            if compiled.has_captures
                && let Some(caps) = compiled.regex.captures(uri)
            {
                for group in 1..caps.len() {
                    let val = caps.get(group).map_or("", |m| m.as_str());
                    captures.push(val.into());
                }
                for (group_idx, name) in &compiled.named_groups {
                    if let Some(m) = caps.get(*group_idx) {
                        named_captures.push((name.clone(), m.as_str().into()));
                    }
                }
            }
            let candidate = LocationMatch {
                location_id: compiled.location_id,
                tier: LocationMatchTier::Regex,
                modifier: meta.modifier,
                pattern: meta.pattern.clone(),
                captures,
                named_captures,
                route_params: SmallVec::new(),
            };
            return Some(ScopeResolutionFull::Final(
                self.descend_nested_full(scope, candidate, uri),
            ));
        }

        // Step 5: Prefix fallback.
        prefix_fallback.map(ScopeResolutionFull::PrefixFallback)
    }

    fn descend_nested_full(
        &self,
        scope: &LocationScope,
        parent_match: LocationMatch,
        uri: &str,
    ) -> LocationMatch {
        if let Some(child_scope) = scope.nested.get(&parent_match.location_id)
            && let Some(res) = self.resolve_scope_full(child_scope, uri)
        {
            return match res {
                ScopeResolutionFull::Final(m) | ScopeResolutionFull::PrefixFallback(m) => m,
            };
        }
        parent_match
    }

    fn build_plain_match(&self, id: LocationId, tier: LocationMatchTier) -> Option<LocationMatch> {
        let meta = self.meta(id)?;
        Some(LocationMatch {
            location_id: id,
            tier,
            modifier: meta.modifier,
            pattern: meta.pattern.clone(),
            captures: SmallVec::new(),
            named_captures: SmallVec::new(),
            route_params: SmallVec::new(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeResolutionFast {
    Final(FastLocationMatch),
    PrefixFallback(FastLocationMatch),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScopeResolutionFull {
    Final(LocationMatch),
    PrefixFallback(LocationMatch),
}

fn compile_scope(
    configs: &[LocationConfig],
    parent: Option<LocationId>,
    all_meta: &mut Vec<CompiledLocationMeta>,
) -> Result<LocationScope, RouterError> {
    let mut exact: AHashMap<Box<str>, LocationId> = AHashMap::new();
    let mut prefix_builder = PrefixRadixBuilder::default();
    let mut matchit_router: Option<matchit::Router<LocationId>> = None;
    let mut regex_patterns: Vec<String> = Vec::new();
    let mut regex_locations: Vec<CompiledLocationRegex> = Vec::new();
    let mut named: AHashMap<Box<str>, LocationId> = AHashMap::new();
    let mut nested: AHashMap<LocationId, LocationScope> = AHashMap::new();

    for cfg in configs {
        let id = LocationId(all_meta.len() as u32);
        all_meta.push(CompiledLocationMeta {
            id,
            modifier: cfg.modifier,
            pattern: cfg.pattern.as_str().into(),
            internal: cfg.internal,
            parent,
        });

        match cfg.modifier {
            LocationModifier::Exact => {
                exact.entry(cfg.pattern.as_str().into()).or_insert(id);
            }
            LocationModifier::Prefix => {
                prefix_builder.insert(
                    cfg.pattern.as_bytes(),
                    PrefixEntry {
                        location_id: id,
                        preferential: false,
                    },
                );
            }
            LocationModifier::PreferentialPrefix => {
                prefix_builder.insert(
                    cfg.pattern.as_bytes(),
                    PrefixEntry {
                        location_id: id,
                        preferential: true,
                    },
                );
            }
            LocationModifier::RegexCaseSensitive => {
                let re = RegexBuilder::new(&cfg.pattern)
                    .size_limit(MAX_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
                    .build()
                    .map_err(|err| RouterError::InvalidRegex {
                        pattern: cfg.pattern.clone(),
                        reason: err.to_string(),
                    })?;
                let has_captures = re.captures_len() > 1;
                let named_groups: Box<[(usize, Box<str>)]> = re
                    .capture_names()
                    .enumerate()
                    .filter_map(|(idx, opt)| opt.map(|n| (idx, n.into())))
                    .collect::<Vec<_>>()
                    .into_boxed_slice();
                regex_patterns.push(cfg.pattern.clone());
                regex_locations.push(CompiledLocationRegex {
                    location_id: id,
                    regex: re,
                    has_captures,
                    named_groups,
                });
            }
            LocationModifier::RegexCaseInsensitive => {
                let re = RegexBuilder::new(&cfg.pattern)
                    .case_insensitive(true)
                    .size_limit(MAX_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
                    .build()
                    .map_err(|err| RouterError::InvalidRegex {
                        pattern: cfg.pattern.clone(),
                        reason: err.to_string(),
                    })?;
                let has_captures = re.captures_len() > 1;
                let named_groups: Box<[(usize, Box<str>)]> = re
                    .capture_names()
                    .enumerate()
                    .filter_map(|(idx, opt)| opt.map(|n| (idx, n.into())))
                    .collect::<Vec<_>>()
                    .into_boxed_slice();
                regex_patterns.push(format!("(?i:{})", cfg.pattern));
                regex_locations.push(CompiledLocationRegex {
                    location_id: id,
                    regex: re,
                    has_captures,
                    named_groups,
                });
            }
            LocationModifier::Named => {
                let clean = cfg.pattern.strip_prefix('@').unwrap_or(&cfg.pattern);
                named.entry(clean.into()).or_insert(id);
            }
            LocationModifier::Matchit => {
                let router = matchit_router.get_or_insert_with(matchit::Router::new);
                router.insert(&cfg.pattern, id).map_err(|err| {
                    RouterError::InvalidMatchitRoute {
                        pattern: cfg.pattern.clone(),
                        reason: err.to_string(),
                    }
                })?;
            }
        }

        if !cfg.nested_locations.is_empty() {
            let child_scope = compile_scope(&cfg.nested_locations, Some(id), all_meta)?;
            nested.insert(id, child_scope);
        }
    }

    let regex_set = if regex_patterns.is_empty() {
        None
    } else {
        Some(
            RegexSetBuilder::new(&regex_patterns)
                .size_limit(MAX_REGEX_SET_SIZE_LIMIT)
                .dfa_size_limit(MAX_REGEX_SET_DFA_SIZE_LIMIT)
                .build()
                .map_err(|err| RouterError::InvalidRegex {
                    pattern: "location regex set".to_owned(),
                    reason: err.to_string(),
                })?,
        )
    };

    Ok(LocationScope {
        exact,
        prefix_trie: PrefixRadixTrie {
            root: prefix_builder.build(),
        },
        matchit_router,
        regex_set,
        regex_locations: regex_locations.into_boxed_slice(),
        named,
        nested,
    })
}
