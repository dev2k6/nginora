//! Lock-free fixed-capacity rate and connection limiters:
//! - [`GcraTable`]: Sharded `CachePadded` 4-way set-associative exact GCRA table (`limit_req`),
//!   OS-seeded (`ahash::RandomState::new()`), atomic `EVICTING_SENTINEL` slot ownership, IPv6 `/64`
//!   subnet normalization, and active-TAT Count-Min Sketch overflow protection (`NGN-SEC-028`).
//! - [`DistributedRateLimitClient`] & [`REDIS_GCRA_LUA_SCRIPT`]: Microsecond-precision atomic Redis
//!   Lua GCRA (`TIME`-based, nil-safe, `dry_run`-aware, SHA-256 collision-free key namespacing)
//!   with per-call timeout and configurable `fail_open` fallback (`NGN-SEC-029`).
//! - [`ConnLimiter`] & [`ConnGuard`]: OS-seeded sharded `CachePadded` 8-way set-associative
//!   single-word atomic connection limiter (`limit_conn`) with RAII decrement on drop.
//! - [`VolumetricFloodDetector`]: Sub-linear-memory global flood detector powered by
//!   `pingora_limits::rate::Rate` (Count-Min Sketch) and `pingora_limits::inflight::Inflight`.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ahash::RandomState;
use crossbeam_utils::CachePadded;
use nginora_config::{
    LimitConnDirective, LimitConnZoneConfig, LimitReqDirective, LimitReqZoneConfig,
    RateLimitBackendConfig, RateSpec, SizeBytes,
};
use pingora_limits::inflight::{Guard as InflightGuard, Inflight};
use pingora_limits::rate::{PROPORTIONAL_RATE_ESTIMATE_CALC_FN, Rate};
use sha2::{Digest, Sha256};

use crate::WafError;
use crate::ip_acl::{canonical_ip, normalize_rate_limit_key};

/// Minimum memory floor (`64 KiB`) used when sizing set-associative rate/conn tables so tiny test
/// zone declarations still allocate at least 1,024 cache-line buckets.
const MIN_ZONE_MEMORY_BYTES: usize = 64 * 1024;

/// Maximum pre-allocation cap (`256 MiB`) per in-memory zone to guard against accidental typo OOM.
const MAX_ZONE_MEMORY_BYTES: usize = 256 * 1024 * 1024;

/// Number of ways per 64-byte cache-line GCRA bucket (`4 * 16B = 64B`).
const GCRA_BUCKET_WAYS: usize = 4;

/// Number of ways per 64-byte cache-line `limit_conn` bucket (`8 * 8B = 64B`).
const CONN_BUCKET_WAYS: usize = 8;

/// Sentinel stored in `GcraSlot::key_hash` while an evicting thread updates `tat_ns` before
/// publishing the new key (`NGN-SEC-028` — eliminates `CAS(0 -> key)` slot-clobber races).
const EVICTING_SENTINEL: u64 = u64::MAX;

/// Canonical microsecond-precision atomic Redis Lua GCRA script (`EVALSHA`) for distributed
/// `rate_limit_backend` (`NGN-SEC-029`).
///
/// Arguments:
/// - `KEYS[1]`: length-prefixed + SHA-256 namespaced rate-limit key
/// - `ARGV[1]`: explicit timestamp in microseconds (`0` to read authoritative Redis `TIME`)
/// - `ARGV[2]`: emission interval `T` in microseconds (`>= 1`, supports rates up to `1,000,000r/s`)
/// - `ARGV[3]`: burst allowance `tau = burst * T` in microseconds
/// - `ARGV[4]`: delay threshold in microseconds (`-1` for `nodelay`, `delay * T` otherwise)
/// - `ARGV[5]`: `1` for `dry_run` (never mutates TAT and marks dry-run), `0` for active enforcement
///
/// Returns `{ allowed (0|1), wait_or_retry_us, dry_run_would_reject (0|1) }`.
pub const REDIS_GCRA_LUA_SCRIPT: &str = r#"
local key = KEYS[1]
local now_us = tonumber(ARGV[1])
if not now_us or now_us <= 0 then
    local t = redis.call('TIME')
    now_us = (tonumber(t[1]) * 1000000) + tonumber(t[2])
end
local interval_us = math.max(1, tonumber(ARGV[2]) or 1)
local burst_us = math.max(0, tonumber(ARGV[3]) or 0)
local delay_thresh_us = tonumber(ARGV[4]) or 0
local dry_run = tonumber(ARGV[5]) or 0

local raw_tat = redis.call('GET', key)
local old_tat = now_us
if raw_tat then
    local parsed_tat = tonumber(raw_tat)
    if parsed_tat and parsed_tat > now_us then
        old_tat = parsed_tat
    end
end

local excess_us = old_tat - now_us
if excess_us > burst_us then
    local retry_us = excess_us - burst_us
    if dry_run == 1 then
        return {1, retry_us, 1}
    end
    return {0, retry_us, 0}
end

if dry_run == 0 then
    local new_tat = old_tat + interval_us
    local ttl_ms = math.ceil(((new_tat - now_us) + interval_us) / 1000)
    redis.call('PSETEX', key, math.max(ttl_ms, 1000), tostring(new_tat))
end

local sleep_us = 0
if dry_run == 0 and delay_thresh_us >= 0 and excess_us > delay_thresh_us then
    sleep_us = excess_us - delay_thresh_us
end
return {1, sleep_us, 0}
"#;

/// Alias for [`REDIS_GCRA_LUA_SCRIPT`].
pub const GCRA_REDIS_LUA_SCRIPT: &str = REDIS_GCRA_LUA_SCRIPT;

// ============================================================================
// Fixed-Capacity Sharded Set-Associative Exact GCRA Rate Limiter (`limit_req`)
// ============================================================================

/// Decision returned by [`GcraTable::check`] for a single `limit_req` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcraDecision {
    /// Request is admitted; if `sleep > Duration::ZERO`, caller sleeps asynchronously before
    /// forwarding upstream (exact Nginx leaky-bucket pacing / `delay=N`).
    Allow {
        /// Required pacing sleep (`Duration::ZERO` when under rate, `nodelay`, or below `delay=N`).
        sleep: Duration,
        /// Remaining burst capacity in whole request units.
        remaining_burst: u32,
    },
    /// Request exceeded `rate + burst`, but `limit_req_dry_run on;` is active so it is logged only.
    DryRunWouldReject {
        /// Time until a slot becomes available.
        retry_after: Duration,
        /// Configured rejection HTTP status (`503` default or `429`).
        status: u16,
    },
    /// Request is rejected immediately (`503` Nginx default or `429` configurable).
    Rejected {
        /// Time until a slot becomes available (`Retry-After`).
        retry_after: Duration,
        /// Configured rejection HTTP status.
        status: u16,
    },
}

impl GcraDecision {
    /// Returns `true` if the request is permitted to proceed (including dry-run mode).
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow { .. } | Self::DryRunWouldReject { .. })
    }
}

#[derive(Debug)]
struct GcraSlot {
    key_hash: AtomicU64,
    tat_ns: AtomicU64,
}

impl Default for GcraSlot {
    fn default() -> Self {
        Self {
            key_hash: AtomicU64::new(0),
            tat_ns: AtomicU64::new(0),
        }
    }
}

/// 64-byte cache-line aligned 4-way set-associative GCRA bucket (`4 * 16 bytes = 64 bytes`).
#[repr(align(64))]
#[derive(Debug, Default)]
struct GcraBucket {
    slots: [GcraSlot; GCRA_BUCKET_WAYS],
}

#[derive(Debug)]
struct GcraShard {
    buckets: Box<[GcraBucket]>,
    bucket_mask: usize,
}

impl GcraShard {
    fn with_power_of_two_buckets(bucket_count: usize) -> Self {
        let count = bucket_count.max(1).next_power_of_two();
        let mut vec = Vec::with_capacity(count);
        let mut idx = 0;
        while idx < count {
            vec.push(GcraBucket::default());
            idx = idx.saturating_add(1);
        }
        Self {
            buckets: vec.into_boxed_slice(),
            bucket_mask: count.saturating_sub(1),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct GcraTiming {
    now_ns: u64,
    interval_ns: u64,
    burst_allowance_ns: u64,
}

/// Fixed-capacity sharded 4-way set-associative exact GCRA rate-limit table.
///
/// Pre-allocates all buckets once at zone initialization. Uses OS-seeded `RandomState::new()`,
/// atomic `EVICTING_SENTINEL` slot claiming, IPv6 `/64` key masking, and a `pingora-limits`
/// Count-Min Sketch overflow guard when all 4 ways in a bucket hold active `tat_ns > now_ns`
/// (`NGN-SEC-028`).
pub struct GcraTable {
    zone_name: String,
    key_expr: String,
    is_ip_key_zone: bool,
    memory_size: SizeBytes,
    rate: RateSpec,
    emission_interval_ns: u64,
    epoch_instant: Instant,
    hasher: RandomState,
    shards: Box<[CachePadded<GcraShard>]>,
    shard_mask: usize,
    overflow_cms: Rate,
    cms_window: Duration,
}

impl fmt::Debug for GcraTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcraTable")
            .field("zone_name", &self.zone_name)
            .field("key_expr", &self.key_expr)
            .field("memory_size", &self.memory_size)
            .field("rate", &self.rate)
            .field("shard_count", &self.shards.len())
            .finish()
    }
}

impl GcraTable {
    /// Creates a pre-allocated [`GcraTable`] from a `limit_req_zone` configuration.
    #[must_use]
    pub fn new(cfg: &LimitReqZoneConfig) -> Self {
        Self::new_at(cfg, Instant::now())
    }

    /// Creates a pre-allocated [`GcraTable`] anchored at `epoch_instant` for deterministic tests.
    #[must_use]
    pub fn new_at(cfg: &LimitReqZoneConfig, epoch_instant: Instant) -> Self {
        let clamped_bytes = cfg
            .memory_size
            .as_usize()
            .clamp(MIN_ZONE_MEMORY_BYTES, MAX_ZONE_MEMORY_BYTES);
        let total_buckets = (clamped_bytes / std::mem::size_of::<GcraBucket>()).max(64);

        let shard_count: usize = if total_buckets >= 16_384 {
            256
        } else if total_buckets >= 4_096 {
            128
        } else {
            64
        };

        let buckets_per_shard = (total_buckets / shard_count).max(1).next_power_of_two();
        let mut shards = Vec::with_capacity(shard_count);
        let mut s = 0;
        while s < shard_count {
            shards.push(CachePadded::new(GcraShard::with_power_of_two_buckets(
                buckets_per_shard,
            )));
            s = s.saturating_add(1);
        }

        let emission_interval_ns = compute_emission_interval_ns(cfg.rate);
        let cms_window = cfg
            .rate
            .period
            .as_duration()
            .clamp(Duration::from_millis(100), Duration::from_secs(60));
        let is_ip_key_zone = cfg.key == "$binary_remote_addr" || cfg.key == "$remote_addr";

        Self {
            zone_name: cfg.name.clone(),
            key_expr: cfg.key.clone(),
            is_ip_key_zone,
            memory_size: cfg.memory_size,
            rate: cfg.rate,
            emission_interval_ns,
            epoch_instant,
            // OS-seeded per-instance RandomState prevents offline collision precomputation (NGN-SEC-028).
            hasher: RandomState::new(),
            shards: shards.into_boxed_slice(),
            shard_mask: shard_count.saturating_sub(1),
            overflow_cms: Rate::new_with_estimator_config(cms_window, 4, 2048),
            cms_window,
        }
    }

    /// Returns the zone identifier (`zone=<name>:<size>`).
    #[must_use]
    pub fn zone_name(&self) -> &str {
        &self.zone_name
    }

    /// Returns the configured key expression (e.g., `"$binary_remote_addr"`).
    #[must_use]
    pub fn key_expr(&self) -> &str {
        &self.key_expr
    }

    /// Returns `true` if `other_cfg` has identical zone sizing, key expression, and rate so this
    /// table can be preserved across a Tier-1 soft reload without resetting active DDoS limits.
    #[must_use]
    pub fn matches_config(&self, other_cfg: &LimitReqZoneConfig) -> bool {
        self.zone_name == other_cfg.name
            && self.key_expr == other_cfg.key
            && self.memory_size == other_cfg.memory_size
            && self.rate == other_cfg.rate
    }

    /// Returns the emission interval $T$ between steady-state requests.
    #[must_use]
    pub const fn emission_interval(&self) -> Duration {
        Duration::from_nanos(self.emission_interval_ns)
    }

    /// Evaluates a request `key` against this zone at the current monotonic `Instant`.
    ///
    /// Matching Nginx behavior: an empty string `key` (`""`, e.g. from a `map` allowlist) bypasses
    /// rate limiting completely!
    #[must_use]
    pub fn check(
        &self,
        key: &str,
        directive: &LimitReqDirective,
        reject_status: u16,
    ) -> GcraDecision {
        self.check_at(key, directive, reject_status, Instant::now())
    }

    /// Evaluates a request `key` against this zone at an explicit monotonic `now` timestamp.
    #[must_use]
    pub fn check_at(
        &self,
        key: &str,
        directive: &LimitReqDirective,
        reject_status: u16,
        now: Instant,
    ) -> GcraDecision {
        if key.is_empty() {
            return GcraDecision::Allow {
                sleep: Duration::ZERO,
                remaining_burst: directive.burst,
            };
        }

        let effective_key = if self.is_ip_key_zone {
            normalize_rate_limit_key(key)
        } else {
            std::borrow::Cow::Borrowed(key)
        };

        let now_ns = self.instant_to_ns(now);
        let key_hash = self.valid_key_hash(effective_key.as_ref());
        let shard_idx = (key_hash as usize) & self.shard_mask;
        let Some(shard) = self.shards.get(shard_idx) else {
            return GcraDecision::Allow {
                sleep: Duration::ZERO,
                remaining_burst: directive.burst,
            };
        };
        let bucket_idx = ((key_hash >> 16) as usize) & shard.bucket_mask;
        let Some(bucket) = shard.buckets.get(bucket_idx) else {
            return GcraDecision::Allow {
                sleep: Duration::ZERO,
                remaining_burst: directive.burst,
            };
        };

        let interval_ns = self.emission_interval_ns;
        let burst_allowance_ns = u64::from(directive.burst).saturating_mul(interval_ns);

        let mut attempt: u8 = 0;
        while attempt < 8 {
            attempt = attempt.saturating_add(1);

            let mut reclaim_way: Option<usize> = None;
            let mut reclaim_key: u64 = 0;
            let mut reclaim_tat: u64 = u64::MAX;
            let mut saw_evicting = false;

            let mut way: usize = 0;
            while way < GCRA_BUCKET_WAYS {
                let Some(slot) = bucket.slots.get(way) else {
                    break;
                };
                let slot_key = slot.key_hash.load(Ordering::Acquire);
                if slot_key == key_hash {
                    let timing = GcraTiming {
                        now_ns,
                        interval_ns,
                        burst_allowance_ns,
                    };
                    if let Some(decision) =
                        self.try_update_hit_slot(slot, key_hash, timing, directive, reject_status)
                    {
                        return decision;
                    }
                    // Key changed mid-CAS; retry outer scan.
                    reclaim_way = None;
                    saw_evicting = true;
                    break;
                }

                if slot_key == EVICTING_SENTINEL {
                    saw_evicting = true;
                } else if slot_key == 0 {
                    // Empty slot has highest reclaim priority.
                    reclaim_way = Some(way);
                    reclaim_key = 0;
                    reclaim_tat = 0;
                } else if reclaim_key != 0 || reclaim_way.is_none() {
                    let slot_tat = slot.tat_ns.load(Ordering::Acquire);
                    // ONLY reclaim expired slots (`slot_tat <= now_ns`); NEVER evict active
                    // penalized entries (`slot_tat > now_ns`) (`NGN-SEC-028`)!
                    if slot_tat <= now_ns && slot_tat < reclaim_tat {
                        reclaim_way = Some(way);
                        reclaim_key = slot_key;
                        reclaim_tat = slot_tat;
                    }
                }
                way = way.saturating_add(1);
            }

            if let Some(way_idx) = reclaim_way {
                let Some(victim_slot) = bucket.slots.get(way_idx) else {
                    break;
                };
                // Claim exclusive slot ownership via `CAS(reclaim_key -> EVICTING_SENTINEL)`
                // BEFORE writing `tat_ns`, eliminating any concurrent slot-clobber race!
                if victim_slot
                    .key_hash
                    .compare_exchange(
                        reclaim_key,
                        EVICTING_SENTINEL,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    let initial_tat = now_ns.saturating_add(interval_ns);
                    victim_slot.tat_ns.store(initial_tat, Ordering::Release);
                    victim_slot.key_hash.store(key_hash, Ordering::Release);
                    return GcraDecision::Allow {
                        sleep: Duration::ZERO,
                        remaining_burst: directive.burst,
                    };
                }
                continue;
            }

            if !saw_evicting {
                // All 4 ways hold active `tat_ns > now_ns`: preserve active penalties and enforce
                // overflow rate limit via fixed-memory `pingora-limits` Count-Min Sketch!
                return self.check_overflow_cms(key_hash, directive, reject_status);
            }
        }

        self.check_overflow_cms(key_hash, directive, reject_status)
    }

    #[inline]
    fn check_overflow_cms(
        &self,
        key_hash: u64,
        directive: &LimitReqDirective,
        reject_status: u16,
    ) -> GcraDecision {
        let window_ns = self.cms_window.as_nanos().min(u128::from(u64::MAX)) as u64;
        let steady_budget = (window_ns / self.emission_interval_ns.max(1)).max(1);
        let max_events = steady_budget.saturating_add(u64::from(directive.burst));

        let observed = self.overflow_cms.observe(&key_hash, 1);

        if observed > 0 && (observed as u64) > max_events {
            let retry_after = Duration::from_nanos(self.emission_interval_ns);
            if directive.dry_run {
                return GcraDecision::DryRunWouldReject {
                    retry_after,
                    status: reject_status,
                };
            }
            return GcraDecision::Rejected {
                retry_after,
                status: reject_status,
            };
        }

        GcraDecision::Allow {
            sleep: Duration::ZERO,
            remaining_burst: 0,
        }
    }

    #[inline]
    fn try_update_hit_slot(
        &self,
        slot: &GcraSlot,
        expected_key: u64,
        timing: GcraTiming,
        directive: &LimitReqDirective,
        reject_status: u16,
    ) -> Option<GcraDecision> {
        let GcraTiming {
            now_ns,
            interval_ns,
            burst_allowance_ns,
        } = timing;
        let mut old_tat = slot.tat_ns.load(Ordering::Acquire);
        let mut cas_tries: u8 = 0;
        while cas_tries < 16 {
            cas_tries = cas_tries.saturating_add(1);
            if slot.key_hash.load(Ordering::Acquire) != expected_key {
                return None;
            }

            let base_tat = old_tat.max(now_ns);
            let excess_ns = base_tat.saturating_sub(now_ns);

            if excess_ns > burst_allowance_ns {
                let retry_after =
                    Duration::from_nanos(excess_ns.saturating_sub(burst_allowance_ns));
                if directive.dry_run {
                    return Some(GcraDecision::DryRunWouldReject {
                        retry_after,
                        status: reject_status,
                    });
                }
                return Some(GcraDecision::Rejected {
                    retry_after,
                    status: reject_status,
                });
            }

            let sleep = if directive.dry_run {
                Duration::ZERO
            } else {
                compute_pacing_sleep(excess_ns, interval_ns, directive)
            };
            let remaining_ns = burst_allowance_ns.saturating_sub(excess_ns);
            let remaining_burst =
                u32::try_from(remaining_ns / interval_ns.max(1)).unwrap_or(u32::MAX);

            let new_tat = base_tat.saturating_add(interval_ns);
            match slot.tat_ns.compare_exchange_weak(
                old_tat,
                new_tat,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(GcraDecision::Allow {
                        sleep,
                        remaining_burst,
                    });
                }
                Err(actual) => {
                    old_tat = actual;
                }
            }
        }

        Some(GcraDecision::Rejected {
            retry_after: Duration::from_nanos(interval_ns),
            status: reject_status,
        })
    }

    #[inline]
    fn instant_to_ns(&self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.epoch_instant).as_nanos();
        // Offset by 1ns so 0 always represents an uninitialized TAT.
        let capped = elapsed.min(u128::from(u64::MAX - 2)) as u64;
        capped.saturating_add(1)
    }

    #[inline]
    fn valid_key_hash<K: Hash + ?Sized>(&self, key: &K) -> u64 {
        match self.hasher.hash_one(key) {
            0 => 1,
            EVICTING_SENTINEL => EVICTING_SENTINEL - 1,
            other => other,
        }
    }
}

#[inline]
fn compute_emission_interval_ns(rate: RateSpec) -> u64 {
    let period_ns = rate.period.as_duration().as_nanos();
    let reqs = u128::from(rate.requests.max(1));
    let interval = (period_ns / reqs).max(1);
    interval.min(u128::from(u64::MAX / 4)) as u64
}

#[inline]
fn compute_pacing_sleep(
    excess_ns: u64,
    interval_ns: u64,
    directive: &LimitReqDirective,
) -> Duration {
    if directive.nodelay || excess_ns == 0 {
        return Duration::ZERO;
    }
    let delay_free_ns = match directive.delay {
        Some(d) => u64::from(d).saturating_mul(interval_ns),
        None => 0,
    };
    if excess_ns <= delay_free_ns {
        Duration::ZERO
    } else {
        Duration::from_nanos(excess_ns.saturating_sub(delay_free_ns))
    }
}

/// Builds a collision-free length-prefixed + SHA-256 namespaced Redis key (`NGN-SEC-029`) so
/// colons inside IPv6 literals or custom keys never collide across zones.
#[must_use]
pub fn format_distributed_rate_limit_key(prefix: &str, zone: &str, raw_key: &str) -> String {
    let mut sha = Sha256::new();
    sha.update(zone.len().to_le_bytes());
    sha.update(zone.as_bytes());
    sha.update(raw_key.len().to_le_bytes());
    sha.update(raw_key.as_bytes());
    let digest_hex = hex::encode(sha.finalize());
    format!("{prefix}{}#{zone}:{digest_hex}", zone.len())
}

// ============================================================================
// Distributed Redis Rate-Limit Adapter + Zone Registry
// ============================================================================

/// Boxed future returned by [`DistributedRateLimitClient`].
pub type BoxRateLimitFuture<'a> =
    Pin<Box<dyn Future<Output = Result<GcraDecision, WafError>> + Send + 'a>>;

/// Pluggable async client trait for distributed `rate_limit_backend redis://...` (`EVALSHA`).
pub trait DistributedRateLimitClient: Send + Sync {
    /// Evaluates a single GCRA check on the remote store.
    fn eval_gcra<'a>(
        &'a self,
        namespaced_key: &'a str,
        emission_interval: Duration,
        directive: &'a LimitReqDirective,
        reject_status: u16,
    ) -> BoxRateLimitFuture<'a>;
}

/// Immutable registry of named `limit_req_zone` tables with optional distributed Redis backend
/// and cross-reload table reuse.
pub struct RateLimitZoneRegistry {
    zones: BTreeMap<String, Arc<GcraTable>>,
    default_status: u16,
    backend_config: Option<RateLimitBackendConfig>,
    distributed_client: Option<Arc<dyn DistributedRateLimitClient>>,
}

impl fmt::Debug for RateLimitZoneRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimitZoneRegistry")
            .field("zones", &self.zones.keys().collect::<Vec<_>>())
            .field("default_status", &self.default_status)
            .field("backend_config", &self.backend_config)
            .field("has_distributed_client", &self.distributed_client.is_some())
            .finish()
    }
}

impl Default for RateLimitZoneRegistry {
    fn default() -> Self {
        Self {
            zones: BTreeMap::new(),
            default_status: 503,
            backend_config: None,
            distributed_client: None,
        }
    }
}

impl RateLimitZoneRegistry {
    /// Compiles all `limit_req_zone` definitions, reusing unchanged [`GcraTable`] instances from
    /// `prev` so Tier-1 soft reloads never reset active rate-limit counters.
    #[must_use]
    pub fn compile(
        zone_configs: &BTreeMap<String, LimitReqZoneConfig>,
        default_status: u16,
        backend_config: Option<RateLimitBackendConfig>,
        prev: Option<&Self>,
    ) -> Self {
        let mut zones = BTreeMap::new();
        for (name, cfg) in zone_configs {
            let table = prev
                .and_then(|p| p.zones.get(name))
                .filter(|existing| existing.matches_config(cfg))
                .cloned()
                .unwrap_or_else(|| Arc::new(GcraTable::new(cfg)));
            zones.insert(name.clone(), table);
        }
        let distributed_client = prev.and_then(|p| p.distributed_client.clone());
        Self {
            zones,
            default_status,
            backend_config,
            distributed_client,
        }
    }

    /// Attaches a live [`DistributedRateLimitClient`] (e.g., multiplexed Redis `EVALSHA` client).
    #[must_use]
    pub fn with_distributed_client(mut self, client: Arc<dyn DistributedRateLimitClient>) -> Self {
        self.distributed_client = Some(client);
        self
    }

    /// Compiles and attaches a [`crate::redis::RedisRateLimitClient`] from the configured
    /// `rate_limit_backend` URL when present.
    pub fn with_redis_backend(mut self) -> Result<Self, WafError> {
        if let Some(ref cfg) = self.backend_config {
            let client = crate::redis::RedisRateLimitClient::from_backend_config(cfg)?;
            self.distributed_client = Some(Arc::new(client));
        }
        Ok(self)
    }

    /// Returns `true` if a live [`DistributedRateLimitClient`] is attached.
    #[must_use]
    pub fn has_distributed_client(&self) -> bool {
        self.distributed_client.is_some()
    }

    /// Returns `true` if a `rate_limit_backend` is configured on this registry.
    #[must_use]
    pub const fn has_backend_config(&self) -> bool {
        self.backend_config.is_some()
    }

    /// Looks up a compiled [`GcraTable`] by zone name.
    #[must_use]
    pub fn get_zone(&self, name: &str) -> Option<&Arc<GcraTable>> {
        self.zones.get(name)
    }

    /// Returns the configured HTTP rejection status (`503` Nginx default or `429`).
    #[must_use]
    pub const fn default_status(&self) -> u16 {
        self.default_status
    }

    /// Synchronously evaluates a slice of `limit_req` directives against local [`GcraTable`]s
    /// (enforcing fail-closed rejection if `rate_limit_backend ... on_error=fail_closed` is active
    /// without a live distributed client, per `NGN-SEC-029`).
    #[must_use]
    pub fn check_local_all<'a, F>(
        &self,
        directives: &[LimitReqDirective],
        mut resolve_key: F,
    ) -> GcraDecision
    where
        F: FnMut(&str) -> &'a str,
    {
        if let Some(ref backend_cfg) = self.backend_config
            && !backend_cfg.fail_open
            && self.distributed_client.is_none()
            && !directives.is_empty()
        {
            return GcraDecision::Rejected {
                retry_after: Duration::from_secs(1),
                status: self.default_status,
            };
        }

        let mut max_sleep = Duration::ZERO;
        let mut min_remaining = u32::MAX;
        let mut dry_run_hit: Option<GcraDecision> = None;

        for dir in directives {
            let Some(table) = self.zones.get(&dir.zone) else {
                continue;
            };
            let key = resolve_key(table.key_expr());
            match table.check(key, dir, self.default_status) {
                GcraDecision::Allow {
                    sleep,
                    remaining_burst,
                } => {
                    if sleep > max_sleep {
                        max_sleep = sleep;
                    }
                    if remaining_burst < min_remaining {
                        min_remaining = remaining_burst;
                    }
                }
                dry @ GcraDecision::DryRunWouldReject { .. } => {
                    dry_run_hit = Some(dry);
                }
                rejected @ GcraDecision::Rejected { .. } => return rejected,
            }
        }

        if let Some(dry) = dry_run_hit
            && max_sleep == Duration::ZERO
        {
            return dry;
        }

        GcraDecision::Allow {
            sleep: max_sleep,
            remaining_burst: if min_remaining == u32::MAX {
                0
            } else {
                min_remaining
            },
        }
    }

    /// Asynchronously evaluates a single `limit_req` directive, using the distributed Redis client
    /// (with strict timeout, length-prefixed SHA-256 key isolation, and `fail_open` fallback to
    /// local [`GcraTable`]) when configured (`NGN-SEC-029`).
    pub async fn check_one_async(&self, directive: &LimitReqDirective, key: &str) -> GcraDecision {
        if key.is_empty() {
            return GcraDecision::Allow {
                sleep: Duration::ZERO,
                remaining_burst: directive.burst,
            };
        }

        let Some(table) = self.zones.get(&directive.zone) else {
            return GcraDecision::Allow {
                sleep: Duration::ZERO,
                remaining_burst: directive.burst,
            };
        };

        let normalized = if table.is_ip_key_zone {
            normalize_rate_limit_key(key)
        } else {
            std::borrow::Cow::Borrowed(key)
        };

        if let Some(ref backend_cfg) = self.backend_config {
            let Some(ref client) = self.distributed_client else {
                if backend_cfg.fail_open {
                    return table.check(normalized.as_ref(), directive, self.default_status);
                }
                return GcraDecision::Rejected {
                    retry_after: table.emission_interval(),
                    status: self.default_status,
                };
            };

            let namespaced = format_distributed_rate_limit_key(
                &backend_cfg.prefix,
                &directive.zone,
                normalized.as_ref(),
            );
            let timeout_dur = backend_cfg
                .timeout
                .as_duration()
                .max(Duration::from_millis(1));
            let fut = client.eval_gcra(
                &namespaced,
                table.emission_interval(),
                directive,
                self.default_status,
            );

            match tokio::time::timeout(timeout_dur, fut).await {
                Ok(Ok(decision)) => return decision,
                Ok(Err(_)) | Err(_) => {
                    if backend_cfg.fail_open {
                        return table.check(normalized.as_ref(), directive, self.default_status);
                    }
                    return GcraDecision::Rejected {
                        retry_after: table.emission_interval(),
                        status: self.default_status,
                    };
                }
            }
        }

        table.check(normalized.as_ref(), directive, self.default_status)
    }

    /// Asynchronously evaluates a slice of `limit_req` directives using the distributed Redis
    /// backend (honoring `fail_open` fallback to local [`GcraTable`] vs `fail_closed`).
    pub async fn check_all_async<'a, F>(
        &self,
        directives: &[LimitReqDirective],
        mut resolve_key: F,
    ) -> GcraDecision
    where
        F: FnMut(&str) -> &'a str,
    {
        let mut max_sleep = Duration::ZERO;
        let mut min_remaining = u32::MAX;
        let mut dry_run_hit: Option<GcraDecision> = None;

        for dir in directives {
            let Some(table) = self.zones.get(&dir.zone) else {
                continue;
            };
            let key = resolve_key(table.key_expr());
            match self.check_one_async(dir, key).await {
                GcraDecision::Allow {
                    sleep,
                    remaining_burst,
                } => {
                    if sleep > max_sleep {
                        max_sleep = sleep;
                    }
                    if remaining_burst < min_remaining {
                        min_remaining = remaining_burst;
                    }
                }
                dry @ GcraDecision::DryRunWouldReject { .. } => {
                    dry_run_hit = Some(dry);
                }
                rejected @ GcraDecision::Rejected { .. } => return rejected,
            }
        }

        if let Some(dry) = dry_run_hit
            && max_sleep == Duration::ZERO
        {
            return dry;
        }

        GcraDecision::Allow {
            sleep: max_sleep,
            remaining_burst: if min_remaining == u32::MAX {
                0
            } else {
                min_remaining
            },
        }
    }
}

// ============================================================================
// Sharded Single-Word Atomic Connection Limiter (`limit_conn`) + RAII Guard
// ============================================================================

/// 64-byte cache-line aligned 8-way set-associative connection counter bucket (`8 * 8B = 64B`).
///
/// Each `AtomicU64` packs `(tag_48bits << 16) | active_count_16bits` so tag matching, occupancy
/// checking, increment, and RAII decrement are single-word lock-free CAS operations with zero
/// torn reads.
#[repr(align(64))]
#[derive(Debug, Default)]
struct ConnBucket {
    slots: [AtomicU64; CONN_BUCKET_WAYS],
}

#[derive(Debug)]
struct ConnShard {
    buckets: Box<[ConnBucket]>,
    bucket_mask: usize,
}

impl ConnShard {
    fn with_power_of_two_buckets(bucket_count: usize) -> Self {
        let count = bucket_count.max(1).next_power_of_two();
        let mut vec = Vec::with_capacity(count);
        let mut idx = 0;
        while idx < count {
            vec.push(ConnBucket::default());
            idx = idx.saturating_add(1);
        }
        Self {
            buckets: vec.into_boxed_slice(),
            bucket_mask: count.saturating_sub(1),
        }
    }
}

/// Bounded OS-seeded sharded atomic `limit_conn_zone` connection counter table (`NGN-SEC-028`).
#[derive(Debug)]
pub struct ConnLimiter {
    zone_name: String,
    key_expr: String,
    is_ip_key_zone: bool,
    memory_size: SizeBytes,
    hasher: RandomState,
    shards: Box<[CachePadded<ConnShard>]>,
    shard_mask: usize,
}

impl ConnLimiter {
    /// Creates a pre-allocated [`ConnLimiter`] sized to `cfg.memory_size`.
    #[must_use]
    pub fn new(cfg: &LimitConnZoneConfig) -> Self {
        let clamped_bytes = cfg
            .memory_size
            .as_usize()
            .clamp(MIN_ZONE_MEMORY_BYTES, MAX_ZONE_MEMORY_BYTES);
        let total_buckets = (clamped_bytes / std::mem::size_of::<ConnBucket>()).max(64);
        let shard_count: usize = if total_buckets >= 8_192 { 128 } else { 64 };
        let buckets_per_shard = (total_buckets / shard_count).max(1).next_power_of_two();

        let mut shards = Vec::with_capacity(shard_count);
        let mut s = 0;
        while s < shard_count {
            shards.push(CachePadded::new(ConnShard::with_power_of_two_buckets(
                buckets_per_shard,
            )));
            s = s.saturating_add(1);
        }

        let is_ip_key_zone = cfg.key == "$binary_remote_addr" || cfg.key == "$remote_addr";

        Self {
            zone_name: cfg.name.clone(),
            key_expr: cfg.key.clone(),
            is_ip_key_zone,
            memory_size: cfg.memory_size,
            // OS-seeded per-instance RandomState prevents offline collision DoS (NGN-SEC-028).
            hasher: RandomState::new(),
            shards: shards.into_boxed_slice(),
            shard_mask: shard_count.saturating_sub(1),
        }
    }

    /// Returns the zone identifier.
    #[must_use]
    pub fn zone_name(&self) -> &str {
        &self.zone_name
    }

    /// Returns the configured key expression (e.g., `"$binary_remote_addr"`).
    #[must_use]
    pub fn key_expr(&self) -> &str {
        &self.key_expr
    }

    /// Returns `true` if `other_cfg` matches this zone's config for Tier-1 reload preservation.
    #[must_use]
    pub fn matches_config(&self, other_cfg: &LimitConnZoneConfig) -> bool {
        self.zone_name == other_cfg.name
            && self.key_expr == other_cfg.key
            && self.memory_size == other_cfg.memory_size
    }

    /// Attempts to acquire 1 connection slot for `key`, enforcing `max_conns`.
    ///
    /// Empty string `key` (`""`) bypasses limiting and returns an inert [`ConnGuard`].
    pub fn try_acquire(self: &Arc<Self>, key: &str, max_conns: u32) -> Result<ConnGuard, u32> {
        if key.is_empty() {
            return Ok(ConnGuard::inert());
        }
        if max_conns == 0 {
            return Err(0);
        }
        let effective_key = if self.is_ip_key_zone {
            normalize_rate_limit_key(key)
        } else {
            std::borrow::Cow::Borrowed(key)
        };
        let max_u16 = u16::try_from(max_conns).unwrap_or(u16::MAX);
        let raw_hash = self.hasher.hash_one(effective_key.as_ref());
        let tag_48 = ((raw_hash >> 16) | 1) & 0x0000_ffff_ffff_ffff;
        let shard_idx = (raw_hash as usize) & self.shard_mask;
        let Some(shard) = self.shards.get(shard_idx) else {
            return Ok(ConnGuard::inert());
        };
        let bucket_idx = ((raw_hash >> 8) as usize) & shard.bucket_mask;
        let Some(bucket) = shard.buckets.get(bucket_idx) else {
            return Ok(ConnGuard::inert());
        };

        let mut attempt: u8 = 0;
        while attempt < 8 {
            attempt = attempt.saturating_add(1);
            let mut free_way: Option<usize> = None;

            let mut way: usize = 0;
            while way < CONN_BUCKET_WAYS {
                let Some(slot) = bucket.slots.get(way) else {
                    break;
                };
                let packed = slot.load(Ordering::Acquire);
                let slot_tag = packed >> 16;
                let slot_count = (packed & 0xffff) as u16;

                if slot_tag == tag_48 && slot_count > 0 {
                    if slot_count >= max_u16 {
                        return Err(u32::from(slot_count));
                    }
                    let next_packed = (tag_48 << 16) | u64::from(slot_count.saturating_add(1));
                    if slot
                        .compare_exchange_weak(
                            packed,
                            next_packed,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return Ok(ConnGuard {
                            limiter: Some(Arc::clone(self)),
                            shard_idx,
                            bucket_idx,
                            way_idx: way,
                            tag_48,
                        });
                    }
                    free_way = None;
                    break;
                }

                if slot_count == 0 && free_way.is_none() {
                    free_way = Some(way);
                }
                way = way.saturating_add(1);
            }

            if let Some(way) = free_way {
                let Some(slot) = bucket.slots.get(way) else {
                    break;
                };
                let curr = slot.load(Ordering::Acquire);
                if (curr & 0xffff) == 0 {
                    let next_packed = (tag_48 << 16) | 1;
                    if slot
                        .compare_exchange_weak(
                            curr,
                            next_packed,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return Ok(ConnGuard {
                            limiter: Some(Arc::clone(self)),
                            shard_idx,
                            bucket_idx,
                            way_idx: way,
                            tag_48,
                        });
                    }
                }
            }
        }

        Err(max_conns)
    }

    /// Reads the current active connection count for `key` (primarily for observability/tests).
    #[must_use]
    pub fn active_count(&self, key: &str) -> u32 {
        if key.is_empty() {
            return 0;
        }
        let effective_key = if self.is_ip_key_zone {
            normalize_rate_limit_key(key)
        } else {
            std::borrow::Cow::Borrowed(key)
        };
        let raw_hash = self.hasher.hash_one(effective_key.as_ref());
        let tag_48 = ((raw_hash >> 16) | 1) & 0x0000_ffff_ffff_ffff;
        let shard_idx = (raw_hash as usize) & self.shard_mask;
        let Some(shard) = self.shards.get(shard_idx) else {
            return 0;
        };
        let bucket_idx = ((raw_hash >> 8) as usize) & shard.bucket_mask;
        let Some(bucket) = shard.buckets.get(bucket_idx) else {
            return 0;
        };
        for slot in &bucket.slots {
            let packed = slot.load(Ordering::Acquire);
            if (packed >> 16) == tag_48 {
                return (packed & 0xffff) as u32;
            }
        }
        0
    }
}

/// RAII connection slot guard stored in `NginoraCtx`.
///
/// Automatically decrements the active connection counter on drop (including abrupt client
/// disconnect or cancelled future), verifying the 48-bit key tag before mutating.
#[derive(Debug)]
pub struct ConnGuard {
    limiter: Option<Arc<ConnLimiter>>,
    shard_idx: usize,
    bucket_idx: usize,
    way_idx: usize,
    tag_48: u64,
}

impl ConnGuard {
    const fn inert() -> Self {
        Self {
            limiter: None,
            shard_idx: 0,
            bucket_idx: 0,
            way_idx: 0,
            tag_48: 0,
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let Some(limiter) = &self.limiter else {
            return;
        };
        let Some(shard) = limiter.shards.get(self.shard_idx) else {
            return;
        };
        let Some(bucket) = shard.buckets.get(self.bucket_idx) else {
            return;
        };
        let Some(slot) = bucket.slots.get(self.way_idx) else {
            return;
        };

        let mut curr = slot.load(Ordering::Acquire);
        loop {
            let slot_tag = curr >> 16;
            let slot_count = (curr & 0xffff) as u16;
            if slot_tag != self.tag_48 || slot_count == 0 {
                break;
            }
            let next_count = slot_count.saturating_sub(1);
            let next_packed = if next_count == 0 {
                0
            } else {
                (self.tag_48 << 16) | u64::from(next_count)
            };
            match slot.compare_exchange_weak(curr, next_packed, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => curr = actual,
            }
        }
    }
}

/// Registry of named `limit_conn_zone` instances preserved across Tier-1 reloads.
#[derive(Debug, Default)]
pub struct ConnLimitZoneRegistry {
    zones: BTreeMap<String, Arc<ConnLimiter>>,
    default_status: u16,
}

impl ConnLimitZoneRegistry {
    /// Compiles `limit_conn_zone` definitions, reusing unchanged [`ConnLimiter`] tables from `prev`.
    #[must_use]
    pub fn compile(
        zone_configs: &BTreeMap<String, LimitConnZoneConfig>,
        default_status: u16,
        prev: Option<&Self>,
    ) -> Self {
        let mut zones = BTreeMap::new();
        for (name, cfg) in zone_configs {
            let limiter = prev
                .and_then(|p| p.zones.get(name))
                .filter(|existing| existing.matches_config(cfg))
                .cloned()
                .unwrap_or_else(|| Arc::new(ConnLimiter::new(cfg)));
            zones.insert(name.clone(), limiter);
        }
        Self {
            zones,
            default_status,
        }
    }

    /// Returns the HTTP rejection status code (`503` Nginx default).
    #[must_use]
    pub const fn default_status(&self) -> u16 {
        self.default_status
    }

    /// Looks up a [`ConnLimiter`] by zone name.
    #[must_use]
    pub fn get_zone(&self, name: &str) -> Option<&Arc<ConnLimiter>> {
        self.zones.get(name)
    }

    /// Attempts to acquire RAII [`ConnGuard`]s for all `directives`. If any directive rejects, all
    /// previously acquired guards in this call drop automatically and `Err(status)` is returned.
    pub fn try_acquire_all<'a, F>(
        &self,
        directives: &[LimitConnDirective],
        mut resolve_key: F,
    ) -> Result<Vec<ConnGuard>, u16>
    where
        F: FnMut(&str) -> &'a str,
    {
        if directives.is_empty() {
            return Ok(Vec::new());
        }
        let mut guards = Vec::with_capacity(directives.len());
        for dir in directives {
            let Some(limiter) = self.zones.get(&dir.zone) else {
                continue;
            };
            let key = resolve_key(limiter.key_expr());
            match limiter.try_acquire(key, dir.number) {
                Ok(g) => guards.push(g),
                Err(_) => return Err(self.default_status),
            }
        }
        Ok(guards)
    }
}

// ============================================================================
// Volumetric Flood Detector (`pingora_limits::rate::Rate` CMS + `Inflight`)
// ============================================================================

/// Configuration for the sub-linear-memory Count-Min Sketch volumetric heavy-hitter tripwire.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloodDetectorConfig {
    /// Sliding estimation window duration (default `1s`).
    pub window: Duration,
    /// Per-IP estimated RPS threshold triggering HTTP `429` mitigation.
    pub max_rps_per_ip: f64,
    /// Per-IP concurrent in-flight requests threshold triggering HTTP `429` mitigation.
    pub max_inflight_per_ip: isize,
    /// Multiplier over `max_rps_per_ip` above which connections drop immediately in Stage 1.
    pub extreme_drop_multiplier: f64,
}

impl Default for FloodDetectorConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(1),
            max_rps_per_ip: 2_000.0,
            max_inflight_per_ip: 512,
            extreme_drop_multiplier: 5.0,
        }
    }
}

/// RAII guard wrapping [`pingora_limits::inflight::Guard`] for active request tracking.
#[derive(Debug)]
pub struct FloodGuard {
    _inner: Option<InflightGuard>,
}

/// Decision returned by [`VolumetricFloodDetector::check_ip`].
#[derive(Debug)]
pub enum FloodDecision {
    /// Request is within global volumetric thresholds.
    Allow {
        /// RAII in-flight guard held until request finishes.
        guard: FloodGuard,
        /// Current estimated per-IP RPS from Count-Min Sketch.
        estimated_rps: f64,
        /// Current estimated per-IP in-flight concurrency.
        inflight: isize,
    },
    /// Heavy-hitter volumetric flood detected.
    FloodDetected {
        /// Estimated RPS from Count-Min Sketch.
        estimated_rps: f64,
        /// Estimated in-flight requests.
        inflight: isize,
        /// `true` when RPS exceeds `max_rps_per_ip * extreme_drop_multiplier` so Stage 1 may drop
        /// the TCP stream immediately.
        drop_immediately: bool,
    },
}

/// Constant-memory volumetric heavy-hitter detector backed by `pingora-limits` Count-Min Sketch.
pub struct VolumetricFloodDetector {
    config: Option<FloodDetectorConfig>,
    cms_rate: Rate,
    cms_inflight: Inflight,
}

impl fmt::Debug for VolumetricFloodDetector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumetricFloodDetector")
            .field("config", &self.config)
            .finish()
    }
}

impl Default for VolumetricFloodDetector {
    fn default() -> Self {
        Self::disabled()
    }
}

impl VolumetricFloodDetector {
    /// Constructs a disabled [`VolumetricFloodDetector`] (zero-overhead passthrough).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            config: None,
            cms_rate: Rate::new_with_estimator_config(Duration::from_secs(1), 4, 64),
            cms_inflight: Inflight::new(),
        }
    }

    /// Constructs an enabled [`VolumetricFloodDetector`] with `pingora-limits` CMS estimators.
    #[must_use]
    pub fn new(config: FloodDetectorConfig) -> Self {
        let window = config.window.max(Duration::from_millis(100));
        Self {
            config: Some(config),
            cms_rate: Rate::new_with_estimator_config(window, 4, 4096),
            cms_inflight: Inflight::new(),
        }
    }

    /// Returns the active configuration, if enabled.
    #[must_use]
    pub const fn config(&self) -> Option<FloodDetectorConfig> {
        self.config
    }

    /// Observes a request from `client_ip` (grouping native IPv6 by `/64` prefix) and evaluates
    /// CMS rate and in-flight tripwires.
    #[must_use]
    pub fn check_ip(&self, client_ip: IpAddr) -> FloodDecision {
        let Some(cfg) = self.config else {
            return FloodDecision::Allow {
                guard: FloodGuard { _inner: None },
                estimated_rps: 0.0,
                inflight: 0,
            };
        };

        let key = match canonical_ip(client_ip) {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => (u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000) | 1,
        };
        let (inflight_guard, inflight) = self.cms_inflight.incr(key, 1);
        let _curr_count = self.cms_rate.observe(&key, 1);
        let estimated_rps = self
            .cms_rate
            .rate_with(&key, PROPORTIONAL_RATE_ESTIMATE_CALC_FN);

        if inflight > cfg.max_inflight_per_ip || estimated_rps > cfg.max_rps_per_ip {
            drop(inflight_guard);
            let extreme_threshold = cfg.max_rps_per_ip * cfg.extreme_drop_multiplier.max(1.0);
            return FloodDecision::FloodDetected {
                estimated_rps,
                inflight,
                drop_immediately: estimated_rps > extreme_threshold,
            };
        }

        FloodDecision::Allow {
            guard: FloodGuard {
                _inner: Some(inflight_guard),
            },
            estimated_rps,
            inflight,
        }
    }
}
