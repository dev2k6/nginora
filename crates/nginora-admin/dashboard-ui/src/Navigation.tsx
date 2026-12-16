import { formatDuration } from "./format";
import type { Dashboard } from "./useDashboard";
import { Button, Dot, Logo, Pill, Select, cx } from "./ui";

export const NAV = [
  { href: "#overview", label: "Overview" },
  { href: "#upstreams", label: "Upstreams" },
  { href: "#waf", label: "WAF" },
  { href: "#cache", label: "Cache" },
  { href: "#certs", label: "Certificates" },
] as const;

export function TelemetryPills({ d, className }: { d: Dashboard; className?: string }) {
  const s = d.stats;
  const cluster = s?.cluster;
  const clusterTone = !cluster?.configured ? "neutral" : cluster.healthy_peers === cluster.peer_count ? "ok" : "warn";

  return (
    <div className={cx("flex flex-wrap items-center gap-1.5 sm:gap-2", className)}>
      <Pill>Epoch <span className="text-fg">{s?.epoch ?? "–"}</span></Pill>
      <Pill>Uptime <span className="text-fg">{s ? formatDuration(s.uptime_secs) : "–"}</span></Pill>
      <Pill>TLS <span className="text-fg">{s?.tls_backend ?? "–"}</span></Pill>
      <Pill tone={clusterTone}>
        Cluster <span className="text-fg">{cluster?.configured ? `${cluster.healthy_peers}/${cluster.peer_count} peers` : "standalone"}</span>
      </Pill>
    </div>
  );
}

export function SidebarContent({
  d,
  active,
  onSelect,
  onClose,
}: {
  d: Dashboard;
  active: string;
  onSelect: (href: string) => void;
  onClose?: () => void;
}) {
  return (
    <>
      <div className="flex items-center justify-between gap-2 px-2.5">
        <div className="flex items-center gap-2.5">
          <Logo />
          <div>
            <p className="text-sm font-medium text-fg">nginora</p>
            <p className="text-[11px] text-dim">Control Plane</p>
          </div>
        </div>
        {onClose ? (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close navigation menu"
            className="inline-flex size-8 items-center justify-center rounded-lg border border-line bg-white/[0.03] text-muted transition-colors hover:border-white/20 hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-soft/70"
          >
            <svg viewBox="0 0 16 16" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true">
              <path d="M4 4l8 8M12 4l-8 8" />
            </svg>
          </button>
        ) : null}
      </div>

      <nav className="mt-7 flex flex-col gap-0.5" aria-label={onClose ? "Dashboard sections (mobile)" : "Dashboard sections"}>
        {NAV.map((n) => (
          <a
            key={n.href}
            href={n.href}
            aria-current={active === n.href ? "location" : undefined}
            onClick={() => {
              onSelect(n.href);
              onClose?.();
            }}
            className={cx(
              "rounded-lg px-2.5 py-2 text-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-soft/70",
              active === n.href ? "bg-white/[0.08] font-medium text-fg" : "text-muted hover:bg-white/[0.04] hover:text-fg",
            )}
          >
            {n.label}
          </a>
        ))}
      </nav>

      <div className="mt-auto rounded-lg border border-line bg-white/[0.02] p-3 text-[11px] text-muted">
        <div className="flex items-center gap-2">
          <Dot tone={d.stats ? "ok" : "neutral"} />
          {d.stats ? "Connected" : d.authBlocked ? "Auth required" : "Waiting for API"}
        </div>
        <p className="mt-1 font-mono text-dim">{d.signedIn ? "token in memory" : "no token"}</p>
      </div>
    </>
  );
}

export function TopBar({ d, navOpen, onOpenNav }: { d: Dashboard; navOpen: boolean; onOpenNav: () => void }) {
  return (
    <header className="sticky top-0 z-30 border-b border-line bg-ink/85 backdrop-blur-xl">
      <div className="flex items-center justify-between gap-2 px-3.5 py-2.5 sm:px-5 lg:py-3">
        <div className="flex min-w-0 items-center gap-2 lg:hidden">
          <button
            type="button"
            onClick={onOpenNav}
            aria-label="Open navigation menu"
            aria-expanded={navOpen}
            aria-controls="mobile-sidebar"
            className="inline-flex size-8 shrink-0 items-center justify-center rounded-lg border border-line bg-white/[0.03] text-fg transition-colors hover:border-white/20 hover:bg-white/[0.06] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-soft/70"
          >
            <svg viewBox="0 0 16 16" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true">
              <path d="M2.5 4.25h11M2.5 8h11M2.5 11.75h11" />
            </svg>
          </button>
          <Logo />
          <span className="truncate text-sm font-medium text-fg">nginora</span>
          <Dot tone={d.stats ? "ok" : "neutral"} />
        </div>

        <TelemetryPills d={d} className="hidden lg:flex" />

        <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
          <Select value={d.intervalMs} onChange={(e) => d.setIntervalMs(Number(e.target.value))} aria-label="Refresh interval" className="py-1 text-xs sm:py-1.5">
            <option value={1000}>1s</option>
            <option value={2000}>2s</option>
            <option value={5000}>5s</option>
            <option value={10000}>10s</option>
            <option value={0}>Paused</option>
          </Select>
          <Button size="sm" onClick={() => void d.refresh()} className="sm:h-8 sm:px-3">Refresh</Button>
          {d.signedIn ? (
            <Button size="sm" onClick={d.signOut} className="sm:h-8 sm:px-3">Sign out</Button>
          ) : (
            <Button size="sm" variant="primary" onClick={() => d.openAuth("")} className="sm:h-8 sm:px-3">Auth</Button>
          )}
        </div>
      </div>
    </header>
  );
}
