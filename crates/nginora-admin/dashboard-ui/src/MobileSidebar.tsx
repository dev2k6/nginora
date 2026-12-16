import { useEffect, useRef } from "react";
import type { Dashboard } from "./useDashboard";
import { SidebarContent } from "./Navigation";
import { cx } from "./ui";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

export function MobileSidebar({
  d,
  active,
  navOpen,
  onSelect,
  onClose,
}: {
  d: Dashboard;
  active: string;
  navOpen: boolean;
  onSelect: (href: string) => void;
  onClose: () => void;
}) {
  const asideRef = useRef<HTMLElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!navOpen) {
      const prev = prevFocusRef.current;
      prevFocusRef.current = null;
      if (prev && prev.isConnected) prev.focus();
      return;
    }

    prevFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const timer = window.setTimeout(() => {
      asideRef.current?.querySelector<HTMLElement>(FOCUSABLE_SELECTOR)?.focus();
    }, 0);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key !== "Tab" || !asideRef.current) return;
      const items = Array.from(asideRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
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
      window.clearTimeout(timer);
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [navOpen, onClose]);

  return (
    <div
      hidden={!navOpen}
      inert={!navOpen}
      className={cx("fixed inset-0 z-50 lg:hidden", navOpen ? "pointer-events-auto" : "pointer-events-none")}
    >
      <div
        onClick={onClose}
        className={cx(
          "absolute inset-0 bg-black/65 backdrop-blur-sm transition-opacity duration-200",
          navOpen ? "opacity-100" : "opacity-0",
        )}
      />
      <aside
        ref={asideRef}
        id="mobile-sidebar"
        role="dialog"
        aria-modal="true"
        aria-label="Navigation sidebar"
        className={cx(
          "relative flex h-full w-64 max-w-[82vw] flex-col border-r border-white/15 bg-ink/95 px-3 py-5 backdrop-blur-xl transition-transform duration-200 ease-out",
          navOpen ? "translate-x-0" : "-translate-x-full",
        )}
      >
        <SidebarContent d={d} active={active} onSelect={onSelect} onClose={onClose} />
      </aside>
    </div>
  );
}
