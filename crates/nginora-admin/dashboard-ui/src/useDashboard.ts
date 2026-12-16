import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, CONFIG, ENDPOINTS, apiFetch, formatSignInError, hasToken, setToken } from "./api";
import type { MutationAck, Stats, WafBan } from "./types";
import { useTokenLifecycle } from "./useTokenLifecycle";

export interface ToastState {
  id: number;
  message: string;
  error: boolean;
}

interface RefreshResult {
  ok: boolean;
  error?: unknown;
}

/** Polling, auth, single-flight concurrency, and mutation state for the dashboard. */
export function useDashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [bans, setBans] = useState<WafBan[]>([]);
  const [rpsHistory, setRpsHistory] = useState<number[]>(() => Array(CONFIG.RPS_HISTORY).fill(0));
  const [authOpen, setAuthOpen] = useState(false);
  const [authError, setAuthError] = useState("");
  const [authBlocked, setAuthBlocked] = useState(false);
  const [signedIn, setSignedIn] = useState(false);
  const [intervalMs, setIntervalMs] = useState(2000);
  const [toast, setToast] = useState<ToastState | null>(null);

  const epochRef = useRef(0);
  const inFlightRef = useRef(false);
  const refreshSeqRef = useRef(0);
  const pollAbortRef = useRef<AbortController | null>(null);

  const showToast = useCallback((message: string, error = false) => {
    setToast({ id: Date.now(), message, error });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 4000);
    return () => window.clearTimeout(t);
  }, [toast]);

  const abortPendingPoll = useCallback(() => {
    refreshSeqRef.current += 1;
    pollAbortRef.current?.abort();
    pollAbortRef.current = null;
    inFlightRef.current = false;
  }, []);

  const openAuth = useCallback((message = "") => {
    setAuthError(message);
    setAuthOpen(true);
  }, []);

  const onExpired = useCallback(() => {
    setAuthBlocked(true);
    openAuth("Session expired after inactivity. Enter Bearer token to reconnect.");
  }, [openAuth]);

  useTokenLifecycle(setSignedIn, onExpired, abortPendingPoll);

  const runRefresh = useCallback(
    async (opts: { fromInterval?: boolean; suppressAuthModal?: boolean } = {}): Promise<RefreshResult> => {
      if (opts.fromInterval && inFlightRef.current) return { ok: false };
      if (!opts.fromInterval) pollAbortRef.current?.abort();
      const seq = ++refreshSeqRef.current;
      const ctrl = new AbortController();
      pollAbortRef.current = ctrl;
      inFlightRef.current = true;

      try {
        const [s, b] = await Promise.all([
          apiFetch<Stats>(ENDPOINTS.stats, { signal: ctrl.signal }),
          apiFetch<{ bans: WafBan[] }>(ENDPOINTS.bans, { signal: ctrl.signal }),
        ]);
        if (seq !== refreshSeqRef.current || ctrl.signal.aborted) return { ok: false };
        epochRef.current = Number(s.epoch) || 0;
        setStats(s);
        setBans(b?.bans ?? []);
        setRpsHistory((h) => [...h.slice(1), Number(s.requests?.rps) || 0]);
        setAuthBlocked(false);
        return { ok: true };
      } catch (err) {
        if (ctrl.signal.aborted || seq !== refreshSeqRef.current) return { ok: false };
        if (err instanceof ApiError && err.status === 401) {
          setToken("");
          setAuthBlocked(true);
          if (!opts.suppressAuthModal) openAuth("Bearer token required to query /v1/stats");
        } else if (err instanceof ApiError && err.status === 429) {
          setAuthBlocked(true);
          if (!hasToken()) setToken("");
          const retryNote = err.retryAfterSecs ? ` Retry after ${err.retryAfterSecs}s.` : "";
          showToast(`Rate limited (HTTP 429):${retryNote || ` ${err.message}`}`, true);
        } else {
          showToast(`Refresh failed: ${(err as Error).message}`, true);
        }
        return { ok: false, error: err };
      } finally {
        if (pollAbortRef.current === ctrl) {
          pollAbortRef.current = null;
          inFlightRef.current = false;
        }
      }
    },
    [openAuth, showToast],
  );

  const refresh = useCallback(async () => (await runRefresh()).ok, [runRefresh]);

  useEffect(() => {
    void runRefresh();
    return () => abortPendingPoll();
  }, [abortPendingPoll, runRefresh]);

  useEffect(() => {
    if (intervalMs <= 0 || authOpen || authBlocked) return;
    const t = window.setInterval(() => void runRefresh({ fromInterval: true }), intervalMs);
    return () => window.clearInterval(t);
  }, [intervalMs, authOpen, authBlocked, runRefresh]);

  const signIn = useCallback(
    async (token: string) => {
      setToken(token);
      const res = await runRefresh({ suppressAuthModal: true });
      if (res.ok) {
        setAuthOpen(false);
        setAuthError("");
        setAuthBlocked(false);
        showToast("Authenticated with Admin API");
        return true;
      }
      setToken("");
      setAuthError(formatSignInError(res.error));
      return false;
    },
    [runRefresh, showToast],
  );

  const signOut = useCallback(() => {
    abortPendingPoll();
    setToken("");
    setAuthBlocked(true);
    openAuth("Signed out. Enter Bearer token to reconnect.");
  }, [abortPendingPoll, openAuth]);

  const mutate = useCallback(
    async <T extends MutationAck = MutationAck & { purged_entries?: number; zone?: string }>(
      label: string,
      path: string,
      method: string,
      body?: unknown,
      withEpoch = true,
      formatSuccess?: (ack: T) => string,
    ): Promise<T | null> => {
      try {
        const ack = await apiFetch<T>(path, {
          method,
          body: body === undefined ? undefined : JSON.stringify(body),
          epoch: withEpoch ? epochRef.current : undefined,
        });
        showToast(formatSuccess ? formatSuccess(ack) : (ack?.message ?? label));
        await runRefresh();
        return ack;
      } catch (err) {
        if (err instanceof ApiError && err.status === 409) {
          if (err.currentEpoch !== undefined) epochRef.current = err.currentEpoch;
          showToast(`${label} conflict: ${err.message}`, true);
          void runRefresh();
          return null;
        }
        showToast(`${label} failed: ${(err as Error).message}`, true);
        return null;
      }
    },
    [runRefresh, showToast],
  );

  return {
    stats,
    bans,
    rpsHistory,
    authOpen,
    authError,
    authBlocked,
    signedIn,
    intervalMs,
    toast,
    setIntervalMs,
    refresh,
    openAuth,
    closeAuth: () => setAuthOpen(false),
    signIn,
    signOut,
    mutate,
    showToast,
  };
}

export type Dashboard = ReturnType<typeof useDashboard>;
