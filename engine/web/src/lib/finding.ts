import type { MessageKey } from "./messages";
import type { Exchange, Limit, Observed, ProofLevel, RunDetail, SeenValue, Verdict } from "./types";

/** What lifts a limit, by what was seen. A limit says a check could not conclude: the fix of the group is
 *  for a failure, and nothing failed. A code with no entry has no condition known here, and none is shown. */
const LIFTS: Record<string, MessageKey> = {
  UNREACHABLE: "advice.unreachable", CERT_AUTHORITY_UNKNOWN: "advice.authority", OLD_PROTOCOL_NOT_OFFERED: "advice.not_offered",
  STOPPED_BY_TARGET: "advice.stopped", REFUSAL_UNREADABLE: "advice.refusal", TEST_TOKEN_REFUSED: "advice.token",
  ACCOUNT_STOPPED: "advice.account", TRANSPORT_HTTP: "advice.transport",
};
export const liftOf = (code?: string | null): MessageKey | undefined => (code ? LIFTS[code] : undefined);

/** The headline of a run: what is proven, what is a signal, what was not concluded, and of how many. */
export interface Headline {
  proven: number; signal: number;
  /** Failures that are neither: read from the target, or posture. */
  other: number;
  /** Checks that said a limit and no verdict, and checks the target cut before they were asked. */
  open: number; cut: number;
  played: number; applicable: number;
}

/** The checks a target that stopped the caller never let the engine send. */
export function cutOf(run: Pick<RunDetail, "campaign">): number {
  return run.campaign?.plan.filter((row) => row.state === "skipped" && row.reason === "stopped_by_target").length ?? 0;
}

export function headlineOf(run: Pick<RunDetail, "proof" | "limits" | "coverage" | "campaign">): Headline {
  return {
    proven: run.proof.proven, signal: run.proof.signal, other: run.proof.declared + run.proof.present,
    open: run.limits.filter((limit) => !limit.held).length, cut: cutOf(run),
    played: run.coverage.played, applicable: run.coverage.applicable,
  };
}

/** One exchange a verdict names, as the engine wrote it in the values: its id, its status, its size, its digest. */
export interface Shot { id: string; status: number | null; bytes: number | null; sha256: string }

export function shotsOf(value: SeenValue | undefined): Shot[] {
  if (value === null || value === undefined || typeof value !== "object") return [];
  if (Array.isArray(value)) return value.flatMap(shotsOf);
  if (!("label" in value) || value.label !== "EXCHANGE" || typeof value.with.id !== "string") return [];
  const number = (one: SeenValue | undefined) => (typeof one === "number" ? one : null);
  return [{ id: value.with.id, status: number(value.with.status), bytes: number(value.with.bytes), sha256: typeof value.with.sha256 === "string" ? value.with.sha256 : "" }];
}

export interface Side { shot: Shot | null; exchange: Exchange }
/** The two sides of a verdict. attack: the exchanges that made the check fail. control: the neutral exchange
 *  the attack is compared with. A verdict read on one answer has no control, and the page says so. */
export interface Sides { attack: Side[]; control: Side[]; rest: Observed | null }

const SIDES = ["attack", "control"];

export function sidesOf(row: Pick<Verdict | Limit, "observed" | "evidence">, evidence: Exchange[]): Sides {
  const values = row.observed?.values ?? {};
  const find = (id: string) => evidence.find((e) => e.id === id);
  const named = (name: string): Side[] => shotsOf(values[name]).flatMap((shot) => {
    const exchange = find(shot.id);
    return exchange ? [{ shot, exchange }] : [];
  });
  const control = named("control");
  let attack = named("attack");
  if (!attack.length) {
    // A verdict that names no attack still kept its exchanges: all of them but the control.
    const witness = new Set(control.map((side) => side.exchange.id));
    attack = (row.evidence ?? []).filter((id) => !witness.has(id)).map(find)
      .filter((e): e is Exchange => Boolean(e)).map((exchange) => ({ shot: null, exchange }));
  }
  const rest = row.observed
    ? { code: row.observed.code, values: Object.fromEntries(Object.entries(values).filter(([name]) => !SIDES.includes(name))) }
    : null;
  return { attack, control, rest };
}

/** What a run holds about one group: its failures, what held, what was not concluded. */
export interface FindingRows { failed: Verdict[]; held: Verdict[]; open: Limit[]; said: Limit[]; cut: number; layer: string }

export function findingOf(run: Pick<RunDetail, "verdicts" | "limits" | "campaign">, tag: string): FindingRows {
  const mine = run.verdicts.filter((v) => v.finding === tag);
  const limits = run.limits.filter((m) => m.finding === tag);
  const rows = run.campaign?.plan.filter((row) => row.group === tag) ?? [];
  return {
    failed: mine.filter((v) => !v.ok), held: mine.filter((v) => v.ok),
    open: limits.filter((m) => !m.held), said: limits.filter((m) => m.held),
    cut: rows.filter((row) => row.state === "skipped" && row.reason === "stopped_by_target").length,
    layer: rows[0]?.layer ?? "",
  };
}

export const PROOF_ORDER: ProofLevel[] = ["proven", "signal", "declared", "present"];
