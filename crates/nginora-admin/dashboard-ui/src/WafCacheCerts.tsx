import { useState, type FormEvent } from "react";
import { ENDPOINTS } from "./api";
import { formatBytes, formatDuration, formatHitRate, formatNumber, hitRateWidth } from "./format";
import type { Dashboard } from "./useDashboard";
import { Button, Card, Input, Pill, SectionHeader, Select, Table, Td, type Tone } from "./ui";

export function WafBans({ d }: { d: Dashboard }) {
  const [cidr, setCidr] = useState("");
  const [ttl, setTtl] = useState("");
  const [reason, setReason] = useState("manual-sre-ban");
  const loading = d.stats === null;
  const emptyText = d.bans.length === 0 && (loading ? "Waiting for Admin API telemetry…" : "No active dynamic bans");

  async function submit(e: FormEvent) {
    e.preventDefault();
    const body: { cidr: string; reason: string; ttl_seconds?: number } = {
      cidr: cidr.trim(),
      reason: reason.trim() || "manual-sre-ban",
    };
    if (ttl.trim()) {
      const t = parseInt(ttl, 10);
      if (!t || t < 1) {
        d.showToast("TTL must be >= 1 second", true);
        return;
      }
      body.ttl_seconds = t;
    }
    const ack = await d.mutate("Ban added", ENDPOINTS.bans, "POST", body);
    if (ack) {
      setCidr("");
      setTtl("");
    }
  }

  return (
    <section id="waf" className="scroll-mt-20">
      <SectionHeader
        eyebrow="Security"
        title="WAF dynamic bans"
        aside={
          <div className="flex flex-wrap items-center gap-2">
            {d.stats ? <Pill tone="violet">ruleset {d.stats.waf.ruleset}</Pill> : null}
            <Pill>{d.bans.length} active</Pill>
          </div>
        }
      />
      <Card className="overflow-hidden">
        <form id="ban-form" onSubmit={submit} className="grid grid-cols-1 gap-2.5 border-b border-line p-4 sm:grid-cols-2 lg:flex lg:items-center lg:gap-2">
          <Input value={cidr} onChange={(e) => setCidr(e.target.value)} aria-label="IP or CIDR to ban" placeholder="IP or CIDR (e.g. 203.0.113.10/32)" required className="w-full sm:col-span-2 lg:min-w-52 lg:flex-1" />
          <Input type="number" min={1} value={ttl} onChange={(e) => setTtl(e.target.value)} aria-label="Ban TTL in seconds" placeholder="TTL sec (blank = permanent)" className="w-full lg:w-52 lg:flex-none" />
          <Input value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Ban reason" placeholder="Reason" className="w-full lg:w-44 lg:flex-none" />
          <Button type="submit" variant="danger" className="w-full sm:col-span-2 lg:w-auto lg:px-5">Ban</Button>
        </form>
        <Table head={["CIDR", "Reason", "TTL remaining", "Created", ""]} bodyId="bans-tbody" empty={emptyText}>
          {d.bans.map((ban) => (
            <tr key={ban.cidr}>
              <Td mono label="CIDR">{ban.cidr}</Td>
              <Td label="Reason">{ban.reason}</Td>
              <Td mono label="TTL remaining">{typeof ban.ttl_remaining_secs === "number" ? formatDuration(ban.ttl_remaining_secs) : "permanent"}</Td>
              <Td mono label="Created" className="text-muted">{ban.created_at}</Td>
              <Td actions className="text-right">
                <Button size="sm" variant="danger" onClick={() => void d.mutate(`Unbanned ${ban.cidr}`, `${ENDPOINTS.bans}?cidr=${encodeURIComponent(ban.cidr)}`, "DELETE")}>
                  Unban
                </Button>
              </Td>
            </tr>
          ))}
        </Table>
      </Card>
    </section>
  );
}

export function CacheZones({ d }: { d: Dashboard }) {
  const zones = d.stats?.cache_zones ?? [];
  const [zone, setZone] = useState("");
  const [key, setKey] = useState("");
  const [prefix, setPrefix] = useState("");
  const selected = zones.some((z) => z.name === zone) ? zone : zones[0]?.name ?? "";
  const asideText = `${zones.length} zone${zones.length === 1 ? "" : "s"}`;
  const emptyText = zones.length === 0 && (d.stats === null ? "Waiting for Admin API telemetry…" : "No cache zones configured");

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!selected) {
      d.showToast("No cache zone selected", true);
      return;
    }
    if (!key.trim() && !prefix.trim()) {
      d.showToast("Provide either an exact cache key or prefix", true);
      return;
    }
    const payload: { zone: string; key?: string; prefix?: string } = { zone: selected };
    if (key.trim()) payload.key = key.trim();
    if (prefix.trim()) payload.prefix = prefix.trim();
    const resp = await d.mutate<{ message?: string; purged_entries?: number; zone?: string }>(
      "Cache purge",
      ENDPOINTS.purge,
      "POST",
      payload,
      false,
      (ack) => `Purged ${ack.purged_entries ?? 0} entries from ${ack.zone ?? selected}`,
    );
    if (resp) {
      setKey("");
      setPrefix("");
    }
  }

  return (
    <section id="cache" className="scroll-mt-20">
      <SectionHeader eyebrow="Edge cache" title="Cache zones" aside={<Pill>{asideText}</Pill>} />
      <Card className="overflow-hidden">
        <form id="purge-form" onSubmit={submit} className="grid grid-cols-1 gap-2.5 border-b border-line p-4 sm:grid-cols-2 lg:flex lg:items-center lg:gap-2">
          <Select value={selected} onChange={(e) => setZone(e.target.value)} aria-label="Cache zone" className="w-full sm:col-span-2 lg:w-44 lg:flex-none">
            {zones.length === 0 ? <option value="">No cache zones</option> : null}
            {zones.map((z) => (
              <option key={z.name} value={z.name}>{z.name}</option>
            ))}
          </Select>
          <Input value={key} onChange={(e) => setKey(e.target.value)} aria-label="Exact cache key" placeholder="Exact key (optional)" className="w-full lg:min-w-44 lg:flex-1" />
          <Input value={prefix} onChange={(e) => setPrefix(e.target.value)} aria-label="Cache key prefix" placeholder="Key prefix (optional)" className="w-full lg:min-w-44 lg:flex-1" />
          <Button type="submit" variant="warn" className="w-full sm:col-span-2 lg:w-auto lg:px-5">Purge</Button>
        </form>
        <Table head={["Zone", "Hit rate", "Hits", "Misses", "Bypasses", "Memory"]} bodyId="cache-tbody" empty={emptyText}>
          {zones.map((z) => (
            <tr key={z.name}>
              <Td mono label="Zone">{z.name}</Td>
              <Td label="Hit rate">
                <div className="flex items-center gap-2">
                  <div className="h-1.5 w-20 overflow-hidden rounded-full bg-white/5">
                    <div className="h-full bg-violet-soft" style={{ width: hitRateWidth(z.hit_rate) }} />
                  </div>
                  <span className="font-mono text-[13px]">{formatHitRate(z.hit_rate)}</span>
                </div>
              </Td>
              <Td mono label="Hits">{formatNumber(z.hits)}</Td>
              <Td mono label="Misses">{formatNumber(z.misses)}</Td>
              <Td mono label="Bypasses">{formatNumber(z.bypasses)}</Td>
              <Td mono label="Memory">{formatBytes(z.memory_bytes)}</Td>
            </tr>
          ))}
        </Table>
      </Card>
    </section>
  );
}

export function Certificates({ d }: { d: Dashboard }) {
  const certs = d.stats?.certs ?? [];
  const emptyText = certs.length === 0 && (d.stats === null ? "Waiting for Admin API telemetry…" : "No TLS certificates loaded");
  const threeDays = 3 * 86400;
  const fourteenDays = 14 * 86400;

  return (
    <section id="certs" className="scroll-mt-20">
      <SectionHeader eyebrow="TLS / ACME" title="Certificates" aside={<Pill>{certs.length} loaded</Pill>} />
      <Card className="overflow-hidden">
        <Table head={["Domains", "Source", "Issuer", "Not after", "Expires in"]} bodyId="certs-tbody" empty={emptyText}>
          {certs.map((c, idx) => {
            const sec = Number(c.seconds_remaining) || 0;
            const tone: Tone = c.expired || sec <= threeDays ? "err" : sec <= fourteenDays ? "warn" : "ok";
            const expiryText = c.expired || sec <= 0 ? "Expired" : `${formatDuration(sec)} (${c.days_remaining}d)`;
            return (
              <tr key={`${c.domains.join(",")}-${c.not_after}-${idx}`}>
                <Td mono label="Domains">{c.domains.join(", ") || "–"}</Td>
                <Td label="Source"><Pill tone="violet">{c.source || "file"}</Pill></Td>
                <Td label="Issuer" className="text-muted">{c.issuer || "–"}</Td>
                <Td mono label="Not after" className="text-muted">{c.not_after || "–"}</Td>
                <Td label="Expires in"><Pill tone={tone}>{expiryText}</Pill></Td>
              </tr>
            );
          })}
        </Table>
      </Card>
    </section>
  );
}
