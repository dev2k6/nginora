import type { ComponentProps, ReactNode } from "react";
import { dotMatrixCellOpacity } from "./format";

export function cx(...parts: (string | false | null | undefined)[]) {
  return parts.filter(Boolean).join(" ");
}

export function Logo() {
  return (
    <svg viewBox="0 0 32 32" className="size-6 shrink-0" aria-hidden="true">
      <rect x="1" y="1" width="30" height="30" rx="8" fill="#0d0d13" stroke="rgba(255,255,255,0.14)" />
      <path d="M10 22V10l12 12V10" fill="none" stroke="#c4bcff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export type Tone = "ok" | "warn" | "err" | "violet" | "neutral";

const TONES: Record<Tone, string> = {
  ok: "border-emerald-400/30 bg-emerald-400/10 text-emerald-300",
  warn: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  err: "border-rose-400/35 bg-rose-400/10 text-rose-300",
  violet: "border-violet-soft/40 bg-violet/12 text-violet-pale",
  neutral: "border-line bg-white/[0.03] text-muted",
};

export function Pill({ tone = "neutral", children, className, id }: { tone?: Tone; children: ReactNode; className?: string; id?: string }) {
  return (
    <span id={id} className={cx("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] whitespace-nowrap", TONES[tone], className)}>
      {children}
    </span>
  );
}

export function Dot({ tone }: { tone: Tone }) {
  const color = { ok: "bg-emerald-400", warn: "bg-amber-300", err: "bg-rose-400", violet: "bg-violet-soft", neutral: "bg-dim" }[tone];
  return <span className={cx("inline-block size-1.5 rounded-full", color)} />;
}

export function Card({ children, className, id }: { children: ReactNode; className?: string; id?: string }) {
  return (
    <div id={id} className={cx("rounded-xl border border-line bg-panel", className)}>
      {children}
    </div>
  );
}

export function SectionHeader({ title, eyebrow, aside }: { title: string; eyebrow?: string; aside?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        {eyebrow ? <p className="mb-1 text-xs font-medium text-violet-soft">{eyebrow}</p> : null}
        <h2 className="text-xl font-medium tracking-tight text-fg">{title}</h2>
      </div>
      {aside}
    </div>
  );
}

type ButtonVariant = "primary" | "ghost" | "danger" | "warn";

const BUTTONS: Record<ButtonVariant, string> = {
  primary: "bg-[#f4f3fa] text-ink border-white/80 hover:bg-white ring-1 ring-violet-soft/35",
  ghost: "bg-white/[0.04] text-fg border-white/12 hover:border-white/25 hover:bg-white/[0.07]",
  danger: "bg-rose-500/10 text-rose-300 border-rose-400/30 hover:bg-rose-500/20",
  warn: "bg-amber-400/10 text-amber-200 border-amber-400/30 hover:bg-amber-400/20",
};

const FOCUS_RING = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-soft/70";

export function Button({ variant = "ghost", size = "md", className, ...props }: ComponentProps<"button"> & { variant?: ButtonVariant; size?: "sm" | "md" }) {
  return (
    <button
      type="button"
      {...props}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 rounded-full border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40",
        FOCUS_RING,
        size === "sm" ? "h-7 px-2.5 text-xs" : "h-9 px-4 text-sm",
        BUTTONS[variant],
        className,
      )}
    />
  );
}

const FIELD = "rounded-lg border border-line bg-black/40 px-3 text-sm text-fg placeholder:text-dim transition-colors focus:border-violet-soft/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-soft/70";

export function Input({ className, ...props }: ComponentProps<"input">) {
  return <input {...props} className={cx(FIELD, !className?.includes("h-") && "h-9", className)} />;
}

export function Select({ className, ...props }: ComponentProps<"select">) {
  return (
    <select
      {...props}
      className={cx(
        "rounded-lg border border-line bg-black/40 px-2.5 py-1.5 text-sm leading-tight text-fg transition-colors focus:border-violet-soft/60",
        FOCUS_RING,
        className,
      )}
    />
  );
}

export function Table({ head, children, bodyId, empty, colSpan }: { head: string[]; children: ReactNode; bodyId?: string; empty?: string | false; colSpan?: number }) {
  return (
    <div className="lg:overflow-x-auto">
      <table className="rtable w-full border-collapse text-sm">
        <thead>
          <tr>
            {head.map((h) => (
              <th key={h} className="border-b border-line px-2 py-2.5 text-left text-[11px] font-normal whitespace-nowrap text-dim xl:px-3">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody id={bodyId}>
          {empty ? (
            <tr data-empty="true">
              <td colSpan={colSpan ?? head.length} data-empty-cell="true" className="px-3 py-8 text-center text-sm text-dim">
                {empty}
              </td>
            </tr>
          ) : (
            children
          )}
        </tbody>
      </table>
    </div>
  );
}

export function Td({
  children,
  mono,
  className,
  label = "",
  actions,
}: {
  children: ReactNode;
  mono?: boolean;
  className?: string;
  label?: string;
  actions?: boolean;
}) {
  return (
    <td
      data-label={label}
      data-actions={actions ? "true" : undefined}
      className={cx("border-b border-white/[0.05] px-2 py-2.5 align-middle xl:px-3", mono && "font-mono text-[13px]", className)}
    >
      {children}
    </td>
  );
}

/** Dot-matrix column chart: values scaled into `rows` lit cells per column. */
export function DotMatrix({ values, rows = 8, cell = 9, className }: { values: number[]; rows?: number; cell?: number; className?: string }) {
  const max = Math.max(1, ...values);
  const cols = values.length;
  const viewWidth = cols * cell;
  const viewHeight = rows * cell;
  const rectSize = cell - 2;
  return (
    <svg viewBox={`0 0 ${viewWidth} ${viewHeight}`} className={cx("h-auto w-full", className)} aria-hidden="true">
      {values.map((v, c) => {
        const lit = v > 0 ? Math.max(1, Math.round((v / max) * rows)) : 0;
        const x = c * cell;
        return Array.from({ length: rows }, (_, r) => {
          const on = rows - r <= lit;
          const y = r * cell;
          return (
            <rect
              key={`${c}-${r}`}
              x={x}
              y={y}
              width={rectSize}
              height={rectSize}
              rx={1.2}
              fill={on ? "#7c6cff" : "#17171f"}
              fillOpacity={dotMatrixCellOpacity(on, lit, rows)}
              className={on ? "dm-cell" : undefined}
            />
          );
        });
      })}
    </svg>
  );
}
