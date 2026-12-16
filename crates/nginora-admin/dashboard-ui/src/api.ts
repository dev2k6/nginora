/**
 * Admin API client. The Bearer token lives only in module memory (never web storage),
 * is cleared after CONFIG.IDLE_TOKEN_TTL_MS of inactivity, and on page hide/unload.
 */

export const CONFIG = {
  IDLE_TOKEN_TTL_MS: 15 * 60 * 1000,
  REQUEST_TIMEOUT_MS: 10_000,
  RPS_HISTORY: 32,
} as const;

export const ENDPOINTS = {
  stats: "/v1/stats",
  bans: "/v1/waf/bans",
  purge: "/v1/cache/purge",
  upstreams: "/v1/upstreams/",
} as const;

export interface ErrorEnvelopePayload {
  error?: {
    code?: string;
    message?: string;
    current_epoch?: number;
    diagnostics?: unknown[];
  };
}

export interface ApiErrorDetails {
  code?: string;
  currentEpoch?: number;
  retryAfterSecs?: number;
  diagnostics?: unknown[];
}

export class ApiError extends Error {
  status: number;
  code?: string;
  currentEpoch?: number;
  retryAfterSecs?: number;
  diagnostics?: unknown[];

  constructor(message: string, status: number, details: ApiErrorDetails = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = details.code;
    this.currentEpoch = details.currentEpoch;
    this.retryAfterSecs = details.retryAfterSecs;
    this.diagnostics = details.diagnostics;
  }
}

let memoryToken = "";
let idleTimer: number | undefined;
const listeners = new Set<(hasToken: boolean, expired: boolean) => void>();

function notify(expired: boolean) {
  listeners.forEach((fn) => fn(Boolean(memoryToken), expired));
}

export function onTokenChange(fn: (hasToken: boolean, expired: boolean) => void) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function bumpIdleTimer() {
  if (idleTimer !== undefined) window.clearTimeout(idleTimer);
  idleTimer = undefined;
  if (!memoryToken) return;
  idleTimer = window.setTimeout(() => {
    memoryToken = "";
    notify(true);
  }, CONFIG.IDLE_TOKEN_TTL_MS);
}

export function setToken(token: string) {
  memoryToken = token;
  bumpIdleTimer();
  notify(false);
}

export function hasToken() {
  return Boolean(memoryToken);
}

function parseRetryAfterSecs(headerVal: string | null): number | undefined {
  if (!headerVal) return undefined;
  const parsed = Number(headerVal.trim());
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined;
  return Math.ceil(parsed);
}

export function formatSignInError(err: unknown): string {
  if (err instanceof ApiError && err.status === 429) {
    const retry = err.retryAfterSecs ?? 5;
    return `Too many failed attempts (HTTP 429). Retry after ${retry}s.`;
  }
  if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
    return "Invalid or unauthorized Bearer token";
  }
  return `Connection failed: ${(err as Error | undefined)?.message ?? "unknown error"}`;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit & { epoch?: number; timeoutMs?: number } = {},
): Promise<T> {
  const { epoch, timeoutMs = CONFIG.REQUEST_TIMEOUT_MS, signal: callerSignal, ...init } = options;
  const method = (init.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
  if (memoryToken) headers.Authorization = `Bearer ${memoryToken}`;
  if (method !== "GET") {
    headers["X-Nginora-Admin"] = "1";
    if (init.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    if (epoch !== undefined) headers["If-Match"] = `"${epoch}"`;
  }

  const ctrl = new AbortController();
  let timedOut = false;
  const onCallerAbort = () => ctrl.abort(callerSignal?.reason);
  if (callerSignal) {
    if (callerSignal.aborted) {
      ctrl.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  const timer = window.setTimeout(() => {
    timedOut = true;
    ctrl.abort(new DOMException("Request timed out", "TimeoutError"));
  }, timeoutMs);

  try {
    const resp = await window.fetch(path, {
      ...init,
      method,
      headers,
      signal: ctrl.signal,
      credentials: "same-origin",
      cache: "no-store",
    });
    const text = await resp.text();
    let data: unknown = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    if (!resp.ok) {
      const errObj = (data as ErrorEnvelopePayload | null)?.error;
      const msg = errObj?.message ?? `HTTP ${resp.status}`;
      throw new ApiError(msg, resp.status, {
        code: typeof errObj?.code === "string" ? errObj.code : undefined,
        currentEpoch: typeof errObj?.current_epoch === "number" ? errObj.current_epoch : undefined,
        retryAfterSecs: parseRetryAfterSecs(resp.headers.get("Retry-After")),
        diagnostics: Array.isArray(errObj?.diagnostics) ? errObj.diagnostics : undefined,
      });
    }
    return data as T;
  } catch (err) {
    if (timedOut) {
      throw new ApiError("Request timed out", 408);
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
    callerSignal?.removeEventListener("abort", onCallerAbort);
  }
}
