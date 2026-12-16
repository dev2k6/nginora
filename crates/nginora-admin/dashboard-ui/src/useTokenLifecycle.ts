import { useEffect } from "react";
import { bumpIdleTimer, onTokenChange, setToken } from "./api";

/** Binds memory-only token expiry, activity idle reset, and page hide/unload wipe. */
export function useTokenLifecycle(
  onSignedInChange: (hasToken: boolean) => void,
  onExpired: () => void,
  onClear: () => void,
) {
  useEffect(() => {
    const off = onTokenChange((has, expired) => {
      onSignedInChange(has);
      if (expired) onExpired();
    });
    const clear = () => {
      onClear();
      setToken("");
    };
    window.addEventListener("pointerdown", bumpIdleTimer, { passive: true });
    window.addEventListener("keydown", bumpIdleTimer);
    window.addEventListener("pagehide", clear);
    window.addEventListener("beforeunload", clear);
    return () => {
      off();
      window.removeEventListener("pointerdown", bumpIdleTimer);
      window.removeEventListener("keydown", bumpIdleTimer);
      window.removeEventListener("pagehide", clear);
      window.removeEventListener("beforeunload", clear);
    };
  }, [onSignedInChange, onExpired, onClear]);
}
