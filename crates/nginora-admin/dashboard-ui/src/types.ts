/** Shapes returned by the nginora-admin `/v1/*` API (subset used by the dashboard). */

export type ServerState = "active" | "drain" | "down";

export interface UpstreamServer {
  addr: string;
  weight: number;
  state: ServerState;
  health: string;
  active_connections: number;
  backup: boolean;
  last_check_latency_ms?: number;
  last_error?: string | null;
}

export interface Upstream {
  name: string;
  algorithm: string;
  servers: UpstreamServer[];
}

export interface StatusBuckets {
  status_2xx: number;
  status_3xx: number;
  status_4xx: number;
  status_5xx: number;
  other: number;
}

export interface CacheZone {
  name: string;
  memory_bytes: number;
  max_disk_bytes?: number | null;
  hits: number;
  misses: number;
  bypasses: number;
  total_requests: number;
  hit_rate: number;
}

export interface CertExpiry {
  domains: string[];
  issuer: string;
  not_after: string;
  source: string;
  days_remaining: number;
  seconds_remaining: number;
  expired: boolean;
}

export interface Stats {
  uptime_secs: number;
  epoch: number;
  tls_backend: string;
  connections: { active: number; accepted: number };
  requests: { total: number; rps: number; status_buckets: StatusBuckets };
  upstreams: Upstream[];
  waf: {
    mode: string;
    ruleset: string;
    active_bans: number;
    inspected_total: number;
    blocked_total: number;
    challenged_total: number;
    rate_limited_total: number;
    conn_limited_total: number;
    detect_only_total: number;
  };
  cache_zones: CacheZone[];
  certs: CertExpiry[];
  cluster: {
    configured: boolean;
    peer_count: number;
    healthy_peers: number;
    last_sync_unix?: number | null;
    overlay_revision: number;
  };
}

export interface WafBan {
  cidr: string;
  reason: string;
  created_at: string;
  ttl_remaining_secs?: number | null;
}

export interface MutationAck {
  message?: string;
}
