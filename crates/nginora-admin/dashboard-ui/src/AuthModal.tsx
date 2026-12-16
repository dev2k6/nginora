import { useEffect, useRef, useState, type FormEvent } from "react";
import type { Dashboard } from "./useDashboard";
import { Button, Input, Logo, cx } from "./ui";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), input:not([disabled]), select:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

export function AuthModal({ d }: { d: Dashboard }) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!d.authOpen) {
      setToken("");
      const prev = prevFocusRef.current;
      prevFocusRef.current = null;
      if (prev && prev.isConnected) prev.focus();
      return;
    }

    prevFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focusTimer = window.setTimeout(() => inputRef.current?.focus(), 0);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setToken("");
        d.closeAuth();
        return;
      }
      if (e.key !== "Tab" || !formRef.current) return;
      const items = Array.from(formRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [d.authOpen, d.closeAuth]);

  function handleCancel() {
    setToken("");
    d.closeAuth();
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const candidate = token.trim();
    if (!candidate) return;
    setBusy(true);
    const ok = await d.signIn(candidate);
    setBusy(false);
    if (ok) setToken("");
  }

  return (
    <div
      id="auth-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-title"
      hidden={!d.authOpen}
      inert={!d.authOpen}
      className={cx(
        "fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm transition-opacity",
        d.authOpen ? "opacity-100" : "pointer-events-none opacity-0",
      )}
    >
      <form
        ref={formRef}
        onSubmit={submit}
        className="relative max-h-[90dvh] w-full max-w-md overflow-y-auto overflow-x-hidden rounded-2xl border border-white/15 bg-panel p-5 ring-1 ring-violet/20 sm:p-7"
      >
        <div className="horizon horizon-modal" />
        <div className="relative">
          <Logo />
          <h3 id="auth-title" className="mt-4 text-lg font-medium text-fg sm:text-xl">
            Admin API authentication
          </h3>
          <p className="mt-1.5 text-sm text-muted">
            Paste a Bearer token. It stays in memory only and is cleared after 15 minutes idle or when you leave the page.
          </p>
          <label htmlFor="auth-token-input" className="sr-only">
            Bearer token secret
          </label>
          <Input
            id="auth-token-input"
            ref={inputRef}
            type="password"
            autoComplete="off"
            aria-label="Bearer token secret"
            placeholder="Bearer token secret"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            className="mt-5 w-full"
            required
          />
          <p role="alert" className="mt-2 min-h-5 text-xs text-rose-300">
            {d.authError}
          </p>
          <div className="mt-3 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
            <Button onClick={handleCancel} className="w-full sm:w-auto">
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy} className="w-full sm:w-auto">
              {busy ? "Connecting…" : "Connect"}
            </Button>
          </div>
        </div>
      </form>
    </div>
  );
}
