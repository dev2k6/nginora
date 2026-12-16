// Local preview server: serves the built dashboard assets plus a mock `/v1/*` Admin API.
// Usage: node mock-server.mjs  ->  http://127.0.0.1:9900/dashboard  (token: demo)
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const assets = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../assets/dashboard");
const TOKEN = "demo";
const MAX_BODY_BYTES = 64 * 1024;
const VALID_STATES = new Set(["active", "drain", "down"]);
const HTML_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const JS_CSP = "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'";

let epoch = 42;
let total = 1_284_310;
let bans = [
  { cidr: "203.0.113.42/32", reason: "sqlmap scanner", created_at: "2026-12-16T06:12:09Z", ttl_remaining_secs: 3480 },
  { cidr: "198.51.100.0/24", reason: "manual-sre-ban", created_at: "2026-12-15T22:40:51Z", ttl_remaining_secs: null },
];
const servers = {
  api_cluster: [
    { addr: "10.0.1.11:8080", weight: 5, state: "active", health: "healthy", active_connections: 412, backup: false, last_check_latency_ms: 0.21, last_error: null },
    { addr: "10.0.1.12:8080", weight: 5, state: "active", health: "healthy", active_connections: 398, backup: false, last_check_latency_ms: 0.24, last_error: null },
    { addr: "10.0.1.13:8080", weight: 1, state: "drain", health: "unhealthy", active_connections: 3, backup: true, last_check_latency_ms: 12.8, last_error: "connect timeout after 2s" },
  ],
  php_fpm: [{ addr: "unix:/run/php/php8.3-fpm.sock", weight: 1, state: "active", health: "healthy", active_connections: 37, backup: false, last_check_latency_ms: 0.34, last_error: null }],
};

function stats() {
  const rps = 5200 + Math.round(Math.sin(Date.now() / 4000) * 1800 + Math.random() * 600);
  total += Math.round(rps * 2);
  return {
    uptime_secs: 3 * 86400 + 4 * 3600 + 17 * 60,
    epoch,
    tls_backend: "openssl",
    connections: { active: 1847, accepted: 9_412_008 },
    requests: {
      total,
      rps,
      status_buckets: {
        status_2xx: Math.round(total * 0.93),
        status_3xx: Math.round(total * 0.04),
        status_4xx: Math.round(total * 0.028),
        status_5xx: Math.round(total * 0.002),
        other: 0,
      },
    },
    upstreams: Object.entries(servers).map(([name, s]) => ({
      name,
      algorithm: name === "api_cluster" ? "least_conn" : "round_robin",
      servers: s,
    })),
    waf: {
      mode: "block",
      ruleset: "crs_core",
      active_bans: bans.length,
      inspected_total: 812_004,
      blocked_total: 49_795,
      challenged_total: 1_203,
      rate_limited_total: 8_411,
      conn_limited_total: 12,
      detect_only_total: 0,
      rate_limit_zones: [],
    },
    cache_zones: [
      { name: "edge_cache", memory_bytes: 268435456, max_disk_bytes: null, hits: 402_118, misses: 51_220, bypasses: 3_004, total_requests: 456_342, hit_rate: 0.881 },
      { name: "static", memory_bytes: 67108864, max_disk_bytes: null, hits: 88_410, misses: 2_011, bypasses: 0, total_requests: 90_421, hit_rate: 0.978 },
    ],
    certs: [
      { domains: ["nginora.com", "www.nginora.com"], issuer: "Let's Encrypt R11", not_after: "2027-02-27T07:05:00Z", source: "acme", days_remaining: 73, seconds_remaining: 73 * 86400, expired: false },
      { domains: ["direct.nginora.com"], issuer: "Let's Encrypt E6", not_after: "2026-12-26T07:05:00Z", source: "acme", days_remaining: 10, seconds_remaining: 10 * 86400, expired: false },
    ],
    cluster: { configured: true, peer_count: 2, healthy_peers: 2, last_sync_unix: Math.floor(Date.now() / 1000), overlay_revision: 18 },
  };
}

function send(res, code, body, type = "application/json; charset=utf-8", extraHeaders = {}) {
  res.writeHead(code, {
    "Content-Type": type,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...extraHeaders,
  });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}

async function readJsonBody(req) {
  let bytes = 0;
  const chunks = [];
  for await (const chunk of req) {
    bytes += chunk.length;
    if (bytes > MAX_BODY_BYTES) {
      throw Object.assign(new Error("request body exceeds 64 KiB limit"), { status: 413 });
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw Object.assign(new Error("invalid JSON body"), { status: 400 });
  }
}

createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url ?? "/", "http://127.0.0.1");
  } catch {
    return send(res, 400, { error: { code: "NGN-E0400", message: "invalid request URL" } });
  }

  if (url.pathname === "/dashboard" || url.pathname === "/dashboard/") {
    return send(res, 200, await readFile(path.join(assets, "index.html"), "utf8"), "text/html; charset=utf-8", {
      "Content-Security-Policy": HTML_CSP,
    });
  }
  if (url.pathname === "/dashboard/app.js") {
    return send(res, 200, await readFile(path.join(assets, "app.js"), "utf8"), "application/javascript; charset=utf-8", {
      "Content-Security-Policy": JS_CSP,
    });
  }
  if (!url.pathname.startsWith("/v1/")) {
    return send(res, 404, { error: { code: "NGN-E0404", message: "not found" } });
  }
  if (req.headers.authorization !== `Bearer ${TOKEN}`) {
    return send(res, 401, { error: { code: "NGN-E0401", message: "missing or invalid bearer token" } });
  }

  let json;
  try {
    json = await readJsonBody(req);
  } catch (err) {
    const status = err?.status ?? 400;
    return send(res, status, { error: { code: `NGN-E0${status}`, message: err.message } });
  }

  if (url.pathname === "/v1/stats" && req.method === "GET") return send(res, 200, stats());
  if (url.pathname === "/v1/waf/bans" && req.method === "GET") return send(res, 200, { epoch, bans });
  if (url.pathname === "/v1/waf/bans" && req.method === "POST") {
    if (typeof json.cidr !== "string" || !json.cidr.trim()) {
      return send(res, 400, { error: { code: "NGN-E0400", message: "cidr is required" } });
    }
    const cidr = json.cidr.trim();
    const reason = typeof json.reason === "string" && json.reason.trim() ? json.reason.trim() : "manual-sre-ban";
    const ttl = typeof json.ttl_seconds === "number" && json.ttl_seconds >= 1 ? Math.floor(json.ttl_seconds) : null;
    bans = [...bans.filter((b) => b.cidr !== cidr), { cidr, reason, created_at: new Date().toISOString(), ttl_remaining_secs: ttl }];
    epoch += 1;
    return send(res, 201, { epoch, message: `Banned ${cidr}` });
  }
  if (url.pathname === "/v1/waf/bans" && req.method === "DELETE") {
    const cidr = url.searchParams.get("cidr");
    bans = bans.filter((b) => b.cidr !== cidr);
    epoch += 1;
    return send(res, 200, { epoch, message: `Unbanned ${cidr ?? ""}` });
  }
  if (url.pathname === "/v1/cache/purge" && req.method === "POST") {
    return send(res, 200, { zone: json.zone, purged_entries: 17 });
  }
  const m = url.pathname.match(/^\/v1\/upstreams\/([^/]+)\/servers$/);
  if (m && req.method === "PATCH") {
    let upName;
    try {
      upName = decodeURIComponent(m[1]);
    } catch {
      return send(res, 400, { error: { code: "NGN-E0400", message: "invalid upstream path encoding" } });
    }
    const srv = servers[upName]?.find((s) => s.addr === url.searchParams.get("addr"));
    if (!srv) return send(res, 404, { error: { code: "NGN-E0404", message: "upstream server not found" } });
    if (typeof json.weight === "number" && Number.isInteger(json.weight) && json.weight >= 1) {
      srv.weight = json.weight;
    }
    if (typeof json.state === "string" && VALID_STATES.has(json.state)) {
      srv.state = json.state;
    }
    epoch += 1;
    return send(res, 200, { epoch, message: "Upstream server updated" });
  }
  return send(res, 404, { error: { code: "NGN-E0404", message: "not found" } });
}).listen(9900, "127.0.0.1", () => console.log("mock admin: http://127.0.0.1:9900/dashboard (token: demo)"));
