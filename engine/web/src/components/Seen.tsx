import { useGuide } from "../lib/guide";
import { usePrefs } from "../lib/prefs";
import type { Observed } from "../lib/types";

/** What a check saw: the short text of its code, then its values as small marks. No sentence. */
export function Seen({ row }: { row: { detail: string; observed?: Observed | null } }) {
  const guide = useGuide();
  const { t } = usePrefs();
  const seen = guide.seen(row);
  if (!seen) return <span className="break-words">{row.detail || t("team.observed.none")}</span>;
  return (
    <div>
      <div className="text-lab-ink">{seen.title}</div>
      {seen.values.map((value) => (
        <div key={value.name} className="mt-1 flex flex-wrap items-baseline gap-x-1.5 gap-y-1 text-xs">
          <span className="text-lab-muted">{value.name}</span>
          {value.parts.map((part, index) => (
            <code key={index} className="rounded border border-lab-border px-1.5 py-0.5 font-mono text-[11px] text-lab-ink2 break-all">{part}</code>
          ))}
        </div>
      ))}
    </div>
  );
}
