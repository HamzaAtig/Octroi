import { Mark, type MarkKind } from "./ui";
import type { Tone } from "../lib/posture";

// Bars drawn in plain HTML. A state wears its color, its mark and its word, and every count is written
// next to its bar: the chart is its own table. A magnitude is drawn in ink, since it is no state.

export interface StatePart { key: string; label: string; count: number; tone: Tone; mark: MarkKind }
const FILL: Record<Tone, string> = {
  danger: "bg-lab-danger", warn: "bg-lab-warn", success: "bg-lab-success", human: "bg-lab-human", muted: "bg-lab-idle",
};

/** One row per category, one segment per state. Every row shares one scale, so a longer bar is a larger count. */
export function StateBars({ rows, legend }: { rows: { key: string; label: string; parts: StatePart[] }[]; legend: StatePart[] }) {
  const most = Math.max(1, ...rows.map((row) => row.parts.reduce((sum, part) => sum + part.count, 0)));
  return (
    <div>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 mb-3 text-xs text-lab-ink2">
        {legend.map((part) => (
          <li key={part.key} className="inline-flex items-center gap-1.5"><Mark kind={part.mark} tone={part.tone} />{part.label}</li>
        ))}
      </ul>
      <ul className="space-y-2">
        {rows.map((row) => {
          const shown = row.parts.filter((part) => part.count > 0);
          return (
            <li key={row.key} className="grid grid-cols-[8.5rem_1fr] items-center gap-x-3 gap-y-0.5">
              <span className="text-sm text-lab-ink truncate" title={row.label}>{row.label}</span>
              <div className="flex items-center gap-2 min-w-0">
                <div className="flex-1 min-w-0 flex gap-0.5 h-3">
                  {shown.map((part) => (
                    <div key={part.key} title={`${row.label} · ${part.label} : ${part.count}`}
                         className={`h-full rounded-sm ${FILL[part.tone]}`} style={{ width: `${(part.count / most) * 100}%`, minWidth: "4px" }} />
                  ))}
                </div>
              </div>
              <span />
              <span className="flex flex-wrap gap-x-3 text-xs text-lab-ink2 tabular-nums">
                {shown.map((part) => (
                  <span key={part.key} className="inline-flex items-center gap-1"><Mark kind={part.mark} tone={part.tone} size={9} />{part.label} <span className="text-lab-ink">{part.count}</span></span>
                ))}
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** One bar per category, all in ink, its count written at its end. */
export function CountBars({ rows, unit }: { rows: { key: string; label: string; count: number; hint?: string }[]; unit?: string }) {
  const most = Math.max(1, ...rows.map((row) => row.count));
  return (
    <ul className="space-y-1.5">
      {rows.map((row) => (
        <li key={row.key} className="grid grid-cols-[8.5rem_1fr] items-center gap-x-3" title={row.hint ?? `${row.label} : ${row.count}${unit ? ` ${unit}` : ""}`}>
          <span className="text-sm text-lab-ink truncate">{row.label}</span>
          <div className="flex items-center gap-2 min-w-0">
            <div className="h-3 rounded-sm bg-lab-ink2" style={{ width: `${(row.count / most) * 100}%`, minWidth: row.count ? "4px" : "0", maxWidth: "calc(100% - 3rem)" }} />
            <span className="text-xs tabular-nums text-lab-ink2">{row.count}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}
