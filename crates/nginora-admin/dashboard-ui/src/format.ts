export function formatDuration(secs: number | null | undefined): string {
  const s = Math.max(0, Math.floor(Number(secs) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

export function formatBytes(bytes: number | null | undefined): string {
  const b = Number(bytes) || 0;
  if (b >= 1073741824) return `${(b / 1073741824).toFixed(1)} GiB`;
  if (b >= 1048576) return `${(b / 1048576).toFixed(1)} MiB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KiB`;
  return `${b} B`;
}

export function formatNumber(n: number | null | undefined): string {
  return (Number(n) || 0).toLocaleString("en-US");
}

export function formatRps(rps: number | null | undefined): string {
  return `${(Number(rps) || 0).toFixed(1)} rps`;
}

export function formatLatency(ms: number | null | undefined): string {
  return typeof ms === "number" ? `${ms.toFixed(2)} ms` : "–";
}

export function calcPercentWidth(part: number, total: number): string {
  if (total <= 0 || part <= 0) return "0%";
  return `${Math.min(100, (part / total) * 100)}%`;
}

export function formatHitRate(rate: number | null | undefined): string {
  const pct = Math.min(100, Math.max(0, (Number(rate) || 0) * 100));
  return `${pct.toFixed(1)}%`;
}

export function hitRateWidth(rate: number | null | undefined): string {
  const pct = Math.min(100, Math.max(0, (Number(rate) || 0) * 100));
  return `${pct}%`;
}

export function dotMatrixCellOpacity(on: boolean, lit: number, rows: number): number {
  if (!on || rows <= 0) return 1;
  return 0.55 + (lit / rows) * 0.45;
}

export function formatNearestCert(certs: readonly { seconds_remaining: number }[]): string {
  if (!certs.length) return "–";
  const minCert = Math.min(...certs.map((c) => Number(c.seconds_remaining) || 0));
  return minCert <= 0 ? "Expired" : formatDuration(minCert);
}
