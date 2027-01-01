import type { Exchange, RunDetail } from "./types";

// The figures of the account of a campaign. Each one is counted from what the run kept: its plan, its
// verdicts, its limits and its exchanges. Nothing here is estimated.

export type Outcome = "failed" | "limit" | "held" | "skipped";
export const OUTCOMES: Outcome[] = ["failed", "limit", "held", "skipped"];
export interface LayerRow { layer: string; failed: number; limit: number; held: number; skipped: number }

/** The outcome of one group of checks: the worst of what its checks said. */
export function outcomeOf(run: RunDetail, group: string): Outcome {
  if (run.verdicts.some((v) => v.finding === group && !v.ok)) return "failed";
  if (run.limits.some((l) => l.finding === group && !l.held)) return "limit";
  const plan = run.campaign?.plan.filter((row) => row.group === group) ?? [];
  // A check the target cut off was not left aside: it applied, and nothing can be said of it.
  if (plan.some((row) => row.state === "skipped" && row.reason === "stopped_by_target")) return "limit";
  return plan.some((row) => row.state === "played") ? "held" : "skipped";
}

/** The groups of checks of a campaign, in the order they were played. */
export function groupsOf(run: RunDetail): { group: string; layer: string }[] {
  const seen = new Map<string, string>();
  for (const row of run.campaign?.plan ?? []) if (!seen.has(row.group)) seen.set(row.group, row.layer);
  return [...seen].map(([group, layer]) => ({ group, layer }));
}

/** The groups by layer and by outcome. One unit is one group, so a bar compares like with like. */
export function byLayer(run: RunDetail): LayerRow[] {
  const rows = new Map<string, LayerRow>();
  for (const layer of run.campaign?.layers ?? []) rows.set(layer, { layer, failed: 0, limit: 0, held: 0, skipped: 0 });
  for (const { group, layer } of groupsOf(run)) {
    if (!rows.has(layer)) rows.set(layer, { layer, failed: 0, limit: 0, held: 0, skipped: 0 });
    rows.get(layer)![outcomeOf(run, group)] += 1;
  }
  return [...rows.values()].filter((row) => row.failed + row.limit + row.held + row.skipped > 0);
}

export const ANSWERS = ["2xx", "3xx", "401", "403", "404", "429", "4xx", "5xx", "tls", "none"] as const;
export type Answer = typeof ANSWERS[number];

function answerOf(exchange: Exchange): Answer {
  const status = exchange.status;
  if (exchange.method === "TLS") return "tls";
  if (status >= 200 && status < 300) return "2xx";
  if (status >= 300 && status < 400) return "3xx";
  if (status === 401 || status === 403 || status === 404 || status === 429) return String(status) as Answer;
  if (status >= 400 && status < 500) return "4xx";
  if (status >= 500) return "5xx";
  return "none";
}

/** What the target answered, by kind of answer, in a fixed order. A kind that never came is left out. */
export function answers(evidence: Exchange[]): { answer: Answer; count: number }[] {
  const counts = new Map<Answer, number>();
  for (const exchange of evidence) counts.set(answerOf(exchange), (counts.get(answerOf(exchange)) ?? 0) + 1);
  return ANSWERS.filter((answer) => counts.has(answer)).map((answer) => ({ answer, count: counts.get(answer)! }));
}

/** The methods sent, most used first. A handshake is no method of HTTP: it is counted with the answers. */
export function methods(evidence: Exchange[]): { method: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const exchange of evidence) if (exchange.method !== "TLS") counts.set(exchange.method, (counts.get(exchange.method) ?? 0) + 1);
  return [...counts].map(([method, count]) => ({ method, count })).sort((a, b) => b.count - a.count || a.method.localeCompare(b.method));
}

export interface Timing {
  seconds: number | null; requests: number;
  /** Requests per second over the whole campaign, and the most the profile allowed. */
  rate: number | null; declared: number | null;
  /** The share of the declared cap that was used, in percent. */
  capShare: number | null;
  /** The time the target took to answer, in milliseconds: the middle one, and the one 95 in 100 stay under. */
  median: number | null; p95: number | null;
}

function percentile(sorted: number[], share: number): number | null {
  if (!sorted.length) return null;
  return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(share * sorted.length) - 1))];
}

export function timing(run: RunDetail): Timing {
  const campaign = run.campaign;
  const requests = campaign?.requests ?? 0;
  const seconds = run.duration ?? null;
  const profile = campaign?.profile;
  const times = (campaign?.evidence ?? []).filter((e) => e.method !== "TLS" && e.status !== 0).map((e) => e.ms).sort((a, b) => a - b);
  return {
    seconds, requests,
    rate: seconds ? Math.round((requests / seconds) * 10) / 10 : null,
    declared: profile ? profile.rate : null,
    capShare: profile && profile.cap ? Math.round((requests / profile.cap) * 100) : null,
    median: percentile(times, 0.5), p95: percentile(times, 0.95),
  };
}

export interface TriedRow { group: string; sent: number; control: boolean }

/** What each group tried, from what its checks said they saw: how many variants they sent or played, and whether
 *  they compared their attack to a control. A group that said neither is left out. */
export function tried(run: RunDetail): TriedRow[] {
  const rows = new Map<string, TriedRow>();
  for (const result of [...run.verdicts, ...run.limits]) {
    const values = result.observed?.values;
    if (!values) continue;
    const sent = typeof values.sent === "number" ? values.sent : typeof values.played === "number" ? values.played : 0;
    const control = values.control !== undefined && values.control !== null;
    if (!sent && !control) continue;
    const row = rows.get(result.finding) ?? { group: result.finding, sent: 0, control: false };
    rows.set(result.finding, { group: row.group, sent: Math.max(row.sent, sent), control: row.control || control });
  }
  return [...rows.values()].sort((a, b) => b.sent - a.sent || a.group.localeCompare(b.group));
}

/** The checks left aside, counted by reason. "needs:..." is one reason whatever was missing. */
export function asideByReason(run: RunDetail): { reason: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const row of run.campaign?.plan ?? []) {
    if (row.state !== "skipped") continue;
    const reason = row.reason.startsWith("needs") ? "needs" : row.reason || "not_chosen";
    counts.set(reason, (counts.get(reason) ?? 0) + 1);
  }
  return [...counts].map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason));
}
