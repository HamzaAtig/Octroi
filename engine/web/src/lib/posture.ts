import type { Severity } from "./types";

/** What a run says about the protection, from the worst severity among its failed checks.
 *  inconclusive: nothing failed, and the target stopped the caller before the end.
 *  unjudged: nothing failed and nothing held, because no control gave a verdict. A target that never
 *  answered is not a protected one. */
export type Posture = "protected" | "inconclusive" | "unjudged" | "watch" | "exposed" | "critical";
export type Tone = "success" | "warn" | "danger" | "human" | "muted";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];
export const rank = (s: Severity | null | undefined) => (s ? 4 - SEVERITY_ORDER.indexOf(s) : 0);

export function postureOf(failed: number, worst: Severity | null, stopped = false, judged?: number): Posture {
  if (failed === 0 && judged === 0) return "unjudged";
  if (failed === 0) return stopped ? "inconclusive" : "protected";
  if (worst === "critical") return "critical";
  if (worst === "high") return "exposed";
  return "watch";
}

export const POSTURE_TONE: Record<Posture, Tone> = {
  protected: "success", inconclusive: "warn", unjudged: "warn", watch: "warn", exposed: "danger", critical: "danger",
};

/** Whether the target stopped the caller before the end of a campaign: the engine says it in a note. */
export function stoppedOf(run: { campaign?: { notes: { code: string }[] } }): boolean {
  return Boolean(run.campaign?.notes.some((note) => note.code === "stopped_by_target"));
}

/** The checks a target that stopped the caller left with no verdict: those asked after the stop, which
 *  the engine kept as limits, and those the brake never let the engine send. */
export function unjudgedOf(run: { limits: { observed?: { code: string } | null }[]; campaign?: { plan: { state: string; reason: string }[] } }): number {
  return run.limits.filter((limit) => limit.observed?.code === "STOPPED_BY_TARGET").length
    + (run.campaign?.plan.filter((row) => row.state === "skipped" && row.reason === "stopped_by_target").length ?? 0);
}

export const SEVERITY_TONE: Record<Severity, Tone> = {
  critical: "danger", high: "danger", medium: "warn", low: "muted",
};
