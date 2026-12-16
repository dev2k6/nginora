import { useEffect, useState, type FormEvent } from "react";
import { ENDPOINTS } from "./api";
import { formatLatency, formatNumber } from "./format";
import type { Dashboard } from "./useDashboard";
import type { Upstream, UpstreamServer } from "./types";
import { Button, Card, Input, Pill, SectionHeader, Table, Td, type Tone } from "./ui";

const healthTone = (h: string): Tone => (h === "healthy" ? "ok" : h === "unhealthy" ? "err" : "warn");
const stateTone = (s: string): Tone => (s === "active" ? "ok" : s === "drain" ? "warn" : "err");

function ServerRow({ up, srv, d }: { up: Upstream; srv: UpstreamServer; d: Dashboard }) {
  const [weight, setWeight] = useState(String(srv.weight || 1));
  const [editingWeight, setEditingWeight] = useState(false);

  useEffect(() => {
    if (!editingWeight) {
      setWeight(String(srv.weight || 1));
    }
  }, [srv.weight, editingWeight]);

  const url = `${ENDPOINTS.upstreams}${encodeURIComponent(up.name)}/servers?addr=${encodeURIComponent(srv.addr)}`;
  const patch = (body: object) => d.mutate("Upstream server updated", url, "PATCH", body);

  function submitWeight(e: FormEvent) {
    e.preventDefault();
    const w = parseInt(weight, 10);
    if (!w || w < 1) {
      d.showToast("Weight must be >= 1", true);
      return;
    }
    setEditingWeight(false);
    void patch({ weight: w });
  }

  return (
    <tr>
      <Td mono label="Peer">
        <div className="inline-flex flex-wrap items-center justify-end gap-x-2 lg:justify-start">
          <span className="lg:max-w-[140px] lg:break-all xl:max-w-none xl:break-normal">{srv.addr}</span>
          {srv.backup ? <span className="font-sans text-xs text-dim">backup</span> : null}
        </div>
      </Td>
      <Td label="Health">
        <div className="inline-flex flex-col items-end lg:items-start">
          <Pill tone={healthTone(srv.health)}>{srv.health}</Pill>
          {srv.last_error ? <div className="mt-1 text-[11px] text-rose-300">{srv.last_error}</div> : null}
        </div>
      </Td>
      <Td label="State">
        <Pill tone={stateTone(srv.state)}>{srv.state}</Pill>
      </Td>
      <Td mono label="Active conns" className="whitespace-nowrap">{formatNumber(srv.active_connections)}</Td>
      <Td mono label="Latency" className="whitespace-nowrap">{formatLatency(srv.last_check_latency_ms)}</Td>
      <Td label="Weight">
        <form onSubmit={submitWeight} className="flex items-center justify-end gap-1.5 lg:justify-start">
          <Input
            type="number"
            min={1}
            value={weight}
            onFocus={() => setEditingWeight(true)}
            onBlur={() => setEditingWeight(false)}
            onChange={(e) => setWeight(e.target.value)}
            aria-label={`Weight for ${srv.addr}`}
            className="h-7 w-14 px-2 text-xs xl:w-16"
          />
          <Button type="submit" size="sm">Set</Button>
        </form>
      </Td>
      <Td label="Controls" actions>
        <div className="flex flex-wrap justify-end gap-1 lg:flex-nowrap xl:gap-1.5">
          <Button size="sm" disabled={srv.state === "active"} onClick={() => void patch({ state: "active" })}>Active</Button>
          <Button size="sm" variant="warn" disabled={srv.state === "drain"} onClick={() => void patch({ state: "drain" })}>Drain</Button>
          <Button size="sm" variant="danger" disabled={srv.state === "down"} onClick={() => void patch({ state: "down" })}>Down</Button>
        </div>
      </Td>
    </tr>
  );
}

export function Upstreams({ d }: { d: Dashboard }) {
  const ups = d.stats?.upstreams ?? [];
  const asideText = `${ups.length} cluster${ups.length === 1 ? "" : "s"}`;
  const emptyLabel = d.stats === null ? "Waiting for Admin API telemetry…" : "No upstream clusters configured";

  return (
    <section id="upstreams" className="scroll-mt-20">
      <SectionHeader eyebrow="Traffic" title="Upstream clusters" aside={<Pill>{asideText}</Pill>} />
      <div id="upstreams-container" className="grid gap-3">
        {ups.length === 0 ? (
          <Card className="p-8 text-center text-sm text-dim">{emptyLabel}</Card>
        ) : (
          ups.map((up) => {
            const healthy = up.servers.filter((s) => s.health === "healthy").length;
            return (
              <Card key={up.name} className="fade-up overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-sm text-fg">{up.name}</span>
                    <Pill tone="violet">{up.algorithm}</Pill>
                  </div>
                  <span className="text-xs text-muted">
                    {healthy}/{up.servers.length} healthy
                  </span>
                </div>
                <Table head={["Peer", "Health", "State", "Conns", "Latency", "Weight", "Controls"]} empty={up.servers.length === 0 && "No servers"}>
                  {up.servers.map((srv) => (
                    <ServerRow key={srv.addr} up={up} srv={srv} d={d} />
                  ))}
                </Table>
              </Card>
            );
          })
        )}
      </div>
    </section>
  );
}
