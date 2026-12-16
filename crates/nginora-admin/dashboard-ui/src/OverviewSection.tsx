import type { ReactNode } from "react";
import { calcPercentWidth, formatNearestCert, formatNumber, formatRps } from "./format";
import type { Dashboard } from "./useDashboard";
import { Card, DotMatrix, Pill, SectionHeader } from "./ui";

function Kpi({ label, value, unit, aside, children }: { label: string; value: string; unit?: string; aside?: ReactNode; children?: ReactNode }) {
  return (
    <Card className="fade-up flex flex-col gap-3 p-4 sm:p-5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs text-muted">{label}</p>
        {aside}
      </div>
      <p className="truncate font-serif text-[2.2rem] leading-none text-fg tabular-nums sm:text-[2.5rem]">
        {value}
        {unit ? <span className="ml-1 text-2xl text-muted">{unit}</span> : null}
      </p>
      {children}
    </Card>
  );
}

export function Overview({ d }: { d: Dashboard }) {
  const s = d.stats;
  const b = s?.requests.status_buckets;
  const total = b ? b.status_2xx + b.status_3xx + b.status_4xx + b.status_5xx : 0;
  const segs: [string, number, string][] = b
    ? [
        ["2xx", b.status_2xx, "bg-emerald-400"],
        ["3xx", b.status_3xx, "bg-violet-soft"],
        ["4xx", b.status_4xx, "bg-amber-300"],
        ["5xx", b.status_5xx, "bg-rose-400"],
      ]
    : [];
  const certs = s?.certs ?? [];
  const nearestCert = formatNearestCert(certs);
  const waf = s?.waf;
  const statusTone = s ? "ok" : "neutral";
  const statusLabel = s ? "live" : d.authBlocked ? "auth required" : "loading";
  const certAside = `${certs.length} cert${certs.length === 1 ? "" : "s"}`;

  return (
    <section id="overview" className="scroll-mt-20">
      <SectionHeader eyebrow="Overview" title="Live telemetry" />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi label="Active connections" value={formatNumber(s?.connections.active)} aside={<Pill tone={statusTone}>{statusLabel}</Pill>}>
          <p className="text-xs text-muted">
            {s ? (
              <>
                Accepted <span className="font-mono text-fg">{formatNumber(s.connections.accepted)}</span>
              </>
            ) : (
              "Waiting for Admin API telemetry…"
            )}
          </p>
        </Kpi>

        <Kpi label="Requests" value={formatNumber(s?.requests.total)} aside={<Pill tone="violet">{formatRps(s?.requests.rps)}</Pill>}>
          <DotMatrix values={d.rpsHistory} rows={6} cell={8} />
          <div className="flex h-1.5 overflow-hidden rounded-full bg-white/5">
            {total > 0 && segs.map(([k, v, c]) => (v > 0 ? <div key={k} className={c} style={{ width: calcPercentWidth(v, total) }} /> : null))}
          </div>
          <div className="grid grid-cols-2 gap-x-3 gap-y-1 font-mono text-[11px] text-muted lg:flex lg:flex-wrap">
            {segs.map(([k, v]) => (
              <span key={k} className="whitespace-nowrap">
                {k} <span className="text-fg">{formatNumber(v)}</span>
              </span>
            ))}
          </div>
        </Kpi>

        <Kpi label="WAF blocked" value={formatNumber(waf?.blocked_total)} aside={<Pill tone={waf?.mode === "block" ? "violet" : "neutral"}>{waf?.mode ?? "off"}</Pill>}>
          <div className="grid grid-cols-3 gap-2 font-mono text-[11px] text-muted">
            <div className="flex flex-col gap-0.5">
              <span className="truncate">Challenged</span>
              <span className="text-fg">{formatNumber(waf?.challenged_total)}</span>
            </div>
            <div className="flex flex-col gap-0.5">
              <span className="truncate">Rate-lim</span>
              <span className="text-fg">{formatNumber(waf?.rate_limited_total)}</span>
            </div>
            <div className="flex flex-col gap-0.5">
              <span className="truncate">Bans</span>
              <span className="text-fg">{formatNumber(waf?.active_bans)}</span>
            </div>
          </div>
        </Kpi>

        <Kpi label="Nearest cert expiry" value={nearestCert} aside={<Pill>{certAside}</Pill>}>
          <p className="text-xs text-muted">
            Cache zones <span className="font-mono text-fg">{s?.cache_zones.length ?? 0}</span>
          </p>
        </Kpi>
      </div>
    </section>
  );
}
