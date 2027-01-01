export type Severity = "critical" | "high" | "medium" | "low";
export type Lang = "en" | "fr";

/** What a check saw: a code of the closed list of the engine, and its values. A value is a number, a text,
 *  a label of the closed list, a list, or what was counted (map). */
export type SeenValue = number | string | null | { label: string; with: Record<string, SeenValue> } | { map: [SeenValue, SeenValue][] } | SeenValue[];
export interface Observed { code: string; values: Record<string, SeenValue> }
export type ProofLevel = "proven" | "signal" | "declared" | "present";
export interface Verdict { finding: string; name: string; ok: boolean; detail: string; proof?: ProofLevel; observed?: Observed | null; evidence?: string[] }
export interface Limit { finding: string; name: string; held: boolean; detail: string; observed?: Observed | null; evidence?: string[] }
export interface CheckRef { finding: string; name: string }
export interface Version { commit: string; subject: string; date: string }

export interface RunSummary {
  id: string;
  at: string;
  mode: string;
  passed: number;
  total: number;
  failed: number;
  limits: number;
  worst: Severity | null;
  duration: number | null;
  version: Version;
  /** A run of the battery in the lab machine, or a campaign on a declared target. */
  kind: "battery" | "campaign";
  target: { id: string; name: string; environment: string } | null;
  /** The run this one plays again, when it is a retest. */
  retestOf?: string | null;
}

/** One request a check sent and what came back, kept without any secret. */
export interface Exchange {
  id: string; note: string; method: string; url: string; sent: Record<string, string>; sentBody: string;
  status: number; headers: Record<string, string>; body: string; ms: number;
}
export type Actor = "engine" | "llm" | "human";
export interface PlanRow {
  check: string; group: string; layer: string; state: "played" | "skipped"; reason: string; selectedBy: string[];
  /** Who decided: the engine, or who asked for a check the engine would have left aside. */
  by?: Actor;
}
/** One decision of the steering, as codes and counts. */
export interface Decision {
  actor: Actor; action: "retest" | "resume" | "choose" | "propose" | "fallback";
  offered?: number; chosen?: number; added?: number; rejected?: number; reason?: string; of?: string;
  model?: string; tokensIn?: number | null; tokensOut?: number | null; ms?: number;
}
export interface Retest { fixed: CheckRef[]; open: CheckRef[]; notReplayed: CheckRef[] }
/** What became of each group the target had stopped, by group id: concluded, stopped again, not replayed. */
export interface Resume { concluded: string[]; stillStopped: string[]; notReplayed: string[] }
/** What the runs of one subject say of a check that failed at least once. */
export interface LedgerEntry {
  finding: string; name: string; state: "open" | "fixed"; since: string; sinceRun: string; firstFailed: string;
  failedRuns: number; comebacks: number;
}
/** What one test kept of one check: its verdict, the exchanges behind it, the technologies of the target. */
export interface Proof {
  run: string; at: string; kind: "battery" | "campaign"; ok: boolean; detail: string; observed?: Observed | null; evidence: Exchange[]; stack: string[];
}
/** A remediation ticket. Its state comes from the tests; a person sets the owner, the due date and the note. */
export interface Ticket extends LedgerEntry {
  id: string; subject: string; severity: Severity;
  history: { state: "open" | "fixed"; at: string; run: string }[];
  owner: string; due: string; note: string; updated: string; overdue: boolean;
  /** The last test the check failed in, and the test that closed the ticket. */
  before: Proof | null; after: Proof | null;
  /** The campaign to play again to try to close it. None for a fixed ticket or a test of the lab battery. */
  retestOf: string | null;
}
export interface TicketPage {
  subject: string; subjects: Subject[]; items: Ticket[];
  counts: { open: number; fixed: number; overdue: number; unowned: number; reopened: number };
}
export interface Fact { kind: string; value: string; evidence: string[]; technology: string | null; declared: boolean | null }
export interface Capability { id: string; by: string; check: string; evidence: string[] }
export interface ChainLink { cap: string; by: string; state: "reached" | "held" | "untested" | "later" }
export interface Chain { id: string; techs: string[]; links: ChainLink[]; reached: number; of: number; open: boolean; stoppedAt: number | null }
/** The declared launch profile of a campaign: the rule it ran under, and the coordination a defender needs. */
export interface Profile {
  name: string; rate: number; cap: number;
  window: { text: string; opens: string; closes: string };
  source: string; authorization: string; contact: string; origin: string;
  destructive: boolean; userAgent: string; brake: { on: boolean; stopAt: number };
  accounts: { name: string; role: string }[];
}
export interface JournalEvent { at: string; code: string; streak?: number; requests?: number }
export interface Campaign {
  steering: string; layers: string[]; plan: PlanRow[]; stack: { declared: string[]; discovered: string[] };
  facts: Fact[]; notes: { code: string; about: string }[]; capabilities: Capability[]; chains: Chain[];
  profile?: Profile; journal?: JournalEvent[]; requests: number; evidence: Exchange[];
  decisions?: Decision[]; retest?: Retest | null; resume?: Resume | null; resumeOf?: string | null;
}
export interface Subject { id: string; kind: "battery" | "campaign"; name: string; runs: number; latestAt: string }

/** What a campaign would play on a target, known before any request. */
export interface PreviewRow {
  check: string; group: string; layer: string; selectedBy: string[]; always: boolean; candidates: string[]; missing: string[];
  state: "ready" | "missing" | "discovery";
  /** Left aside by the engine alone: a person or a model may ask for it. Absent from an older preview. */
  optional?: boolean;
}
export interface Preview {
  blocked: string | null; layers: { id: string; written: boolean }[]; checks: PreviewRow[]; notes: { code: string; about: string }[];
}

export interface Changes { regressed: CheckRef[]; fixed: CheckRef[]; added: CheckRef[]; removed: CheckRef[] }

/** The run as the API sends it: `limits` is the list, where a summary has the count. */
export interface RunDetail extends Omit<RunSummary, "limits"> {
  verdicts: Verdict[];
  limits: Limit[];
  /** The headline: failures by level of proof, and what was played of what applied to the target. */
  proof: Record<ProofLevel, number>;
  coverage: { played: number; applicable: number };
  previous: RunSummary | null;
  next: string | null;
  changes: Changes | null;
  campaign?: Campaign;
}

export interface RunPage { total: number; page: number; pages: number; size: number; items: RunSummary[] }
export interface Overview { latest: RunDetail | null; trend: RunSummary[]; subject: string; subjects: Subject[]; ledger?: LedgerEntry[] }

export interface GuideGroup {
  title: string;
  goal?: string;
  how?: string;
  attack: string;
  control: string;
  fix: string;
  limits?: string;
  family?: string;
  severity?: Severity;
  read?: string[];
  /** The layer of a target this group belongs to. The groups of the lab battery have none. */
  layer?: string;
  /** The correction in the words of a product, shown when the target is made of it. */
  fixBy?: Record<string, string>;
  /** What the measure counted for the checks of this group: wrong failures of the times nothing was open,
   *  missed weaknesses of the times one was open, over this many conditions of a real deployment. */
  measured?: { false: number; closed: number; miss: number; open: number; conditions: number };
  /** The entries of the frameworks this group answers to, by framework. */
  maps?: Record<string, string[]>;
}
export interface Framework {
  title: string; short?: string; url: string; checked?: string;
  entries: Record<string, { title: string; label?: string; url?: string }>;
}
export interface GuideLang {
  families: Record<string, string>;
  severities: Record<string, string>;
  groups: Record<string, GuideGroup>;
  references?: Record<string, { title: string; url: string }>;
  checks?: Record<string, string>;
  layers?: Record<string, string>;
  frameworks?: Record<string, Framework>;
  /** What a failed check lets an attacker do, and the title of each attack path: texts of the packs. */
  capabilities?: Record<string, string>;
  chains?: Record<string, string>;
  /** The closed lists of what a check may say it saw, in this language. */
  observed?: { observations: Record<string, string>; values: Record<string, string>; labels: Record<string, string> };
}
export interface Guides { en: GuideLang; fr: GuideLang }

export type StepState = "pending" | "running" | "done" | "failed" | "stopped";
export interface PlanProposalRow { check: string; group: string; layer: string; selectedBy: string[] }
/** A check the engine leaves aside and a person may add, and why it is aside. */
export interface PlanOfferRow {
  check: string; group: string; layer: string; aside: "optional" | "not_in_context"; candidates: string[];
}
export interface PlanProposal {
  target: string; layers: string[];
  technologies: { declared: string[]; discovered: string[] };
  checks: PlanProposalRow[];
  /** Absent from a plan written before the offer was shown: then there is nothing to add. */
  offer?: PlanOfferRow[];
}
export interface LaunchState {
  run: {
    state: "idle" | "running" | "waiting" | "done" | "failed" | "stopped";
    kind: "battery" | "campaign";
    target: { id: string; name: string } | null;
    startedAt: string | null;
    endedAt: string | null;
    resultId: string | null;
    exitCode: number | null;
    steps: { name: string; state: StepState; seconds: number | null }[];
    plan: PlanProposal | null;
    log: string[];
  };
  lab: {
    version: Version;
    uncommitted: number;
    imagesBuilt: boolean;
    machineReady: boolean;
    machineRunning: boolean;
    campaignExists: boolean;
    demo?: boolean;
  };
}
