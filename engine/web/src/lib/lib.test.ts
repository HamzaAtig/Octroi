import { describe, expect, it } from "vitest";
import { en, fr } from "./messages";
import { translate } from "./prefs";
import { postureOf, unjudgedOf } from "./posture";
import { buildGuide, byFamily, bySeverity } from "./guide";
import { answers, asideByReason, byLayer, methods, timing, tried } from "./account";
import { findingOf, headlineOf, liftOf, sidesOf } from "./finding";
import type { Exchange, Guides, RunDetail } from "./types";

describe("messages", () => {
  it("has the same keys and the same placeholders in both languages", () => {
    expect(Object.keys(fr).sort()).toEqual(Object.keys(en).sort());
    const holes = (text: string) => (text.match(/\{\w+\}/g) ?? []).sort();
    for (const key of Object.keys(en) as (keyof typeof en)[]) expect(holes(fr[key]), key).toEqual(holes(en[key]));
  });
  it("holds no long dash", () => {
    for (const text of [...Object.values(en), ...Object.values(fr)]) expect(text).not.toMatch(/[\u2013\u2014]/);
  });
  it("fills the values of a sentence", () => {
    expect(translate("fr", "history.result.clean", { passed: 3, total: 4 })).toBe("3 sur 4 tenus");
  });
});

describe("posture", () => {
  it("follows the worst severity among the failed checks", () => {
    expect(postureOf(0, null)).toBe("protected");
    // Nothing failed, and the target stopped the caller: that is not a protection that was shown.
    expect(postureOf(0, null, true)).toBe("inconclusive");
    expect(postureOf(1, "high", true)).toBe("exposed");
    // Nothing failed and nothing held: a target that never answered is not a protected one.
    expect(postureOf(0, null, false, 0)).toBe("unjudged");
    expect(postureOf(0, null, true, 0)).toBe("unjudged");
    expect(postureOf(0, null, false, 12)).toBe("protected");
    expect(postureOf(1, "low", false, 1)).toBe("watch");
    expect(postureOf(2, "low")).toBe("watch");
    expect(postureOf(2, "medium")).toBe("watch");
    expect(postureOf(1, "high")).toBe("exposed");
    expect(postureOf(1, "critical")).toBe("critical");
  });
});

const guides: Guides = {
  en: {
    families: { access: "Access", prompt: "Prompt" }, severities: { critical: "c", high: "h" },
    groups: {
      base: { title: "Login", attack: "a", control: "c", fix: "f", family: "access", severity: "critical", read: ["R1"] },
      F9: { title: "Injection", attack: "a", control: "c", fix: "f", family: "prompt", severity: "high", read: [] },
    },
    references: { R1: { title: "Ref", url: "https://example.org" } },
  },
  fr: {
    families: { access: "Accès", prompt: "Prompt" }, severities: { critical: "c", high: "h" },
    groups: { base: { title: "Connexion", attack: "a", control: "c", fix: "f" } },
    checks: { "no token: 401": "sans jeton : 401" },
  },
};
const verdicts = [
  { finding: "base", name: "no token: 401", ok: true, detail: "" },
  { finding: "F9", name: "ROT13 is refused", ok: false, detail: "" },
  { finding: "base", name: "forged token: 401", ok: false, detail: "" },
];

describe("guide", () => {
  it("reads in French and falls back to English", () => {
    const guide = buildGuide(guides, "fr");
    expect(guide.group("base").title).toBe("Connexion");
    expect(guide.group("F9").title).toBe("Injection");
    expect(guide.group("base").severity).toBe("critical");
    expect(guide.check("no token: 401")).toBe("sans jeton : 401");
    expect(guide.check("unknown name")).toBe("unknown name");
    expect(guide.references[0].usedBy).toEqual(["Connexion"]);
    expect(buildGuide(guides, "en").check("no token: 401")).toBe("no token: 401");
  });
  it("words what a check saw from its code, in the language of the reader", () => {
    const lists = (lang: "en" | "fr") => ({
      observations: { FORGED_TOKENS_ACCEPTED: lang === "fr" ? "Jetons forgés acceptés" : "Forged tokens accepted" },
      values: { sent: lang === "fr" ? "envoyés" : "sent", accepted: lang === "fr" ? "acceptés" : "accepted" },
      labels: { SIGNED_WITH_GUESS: lang === "fr" ? "{alg} signé avec '{secret}'" : "{alg} signed with '{secret}'" },
    });
    const both = { en: { ...guides.en, observed: lists("en") }, fr: { ...guides.fr, observed: lists("fr") } };
    const row = { detail: "the line the file kept", observed: { code: "FORGED_TOKENS_ACCEPTED", values: {
      sent: 51, accepted: { map: [[{ label: "SIGNED_WITH_GUESS", with: { alg: "HS256", secret: "changeit" } }, 200]] as [never, never][] } } } };
    expect(buildGuide(both, "fr").seen(row)).toEqual({ title: "Jetons forgés acceptés", values: [
      { name: "envoyés", parts: ["51"] }, { name: "acceptés", parts: ["HS256 signé avec 'changeit' → 200"] }] });
    expect(buildGuide(both, "en").seenLine(row)).toBe("Forged tokens accepted (sent: 51; accepted: HS256 signed with 'changeit' → 200)");
    // A result that only kept a text, or a code this console does not know, is shown as it was kept.
    expect(buildGuide(both, "fr").seen({ observed: null })).toBeNull();
    expect(buildGuide(both, "fr").seenLine({ detail: "answered 200", observed: { code: "UNKNOWN", values: {} } })).toBe("answered 200");
  });
  it("words the control, the attack and the variant a failure names", () => {
    const lists = (lang: "en" | "fr") => ({
      observations: { FILES_SERVED: lang === "fr" ? "Fichiers servis" : "Files served" },
      values: { control: lang === "fr" ? "Témoin" : "Control", attack: lang === "fr" ? "Attaque" : "Attack", variant: lang === "fr" ? "Variante" : "Variant" },
      labels: { EXCHANGE: lang === "fr" ? "{id} : statut {status}, {bytes} octets, sha256 {sha256}" : "{id}: status {status}, {bytes} bytes, sha256 {sha256}",
                WORD_NULL: lang === "fr" ? "le mot null" : "the word null" },
    });
    const both = { en: { ...guides.en, observed: lists("en") }, fr: { ...guides.fr, observed: lists("fr") } };
    const shot = (id: string, status: number) => ({ label: "EXCHANGE", with: { id, status, bytes: 49, sha256: "00e478c323999375" } });
    const row = { detail: "", observed: { code: "FILES_SERVED", values: {
      control: shot("e3", 401), attack: [shot("e9", 200)], variant: { label: "WORD_NULL", with: {} } } } };
    expect(buildGuide(both, "fr").seen(row)).toEqual({ title: "Fichiers servis", values: [
      { name: "Témoin", parts: ["e3 : statut 401, 49 octets, sha256 00e478c323999375"] },
      { name: "Attaque", parts: ["e9 : statut 200, 49 octets, sha256 00e478c323999375"] },
      { name: "Variante", parts: ["le mot null"] }] });
  });
  it("counts by family and orders failures by severity", () => {
    const guide = buildGuide(guides, "en");
    const rows = byFamily(guide, verdicts, [{ finding: "F9", name: "x", held: false, detail: "" }]);
    expect(rows.map((r) => [r.key, r.held, r.total, r.failed, r.limits, r.worst])).toEqual([
      ["access", 1, 2, 1, 0, "critical"], ["prompt", 0, 1, 1, 1, "high"]]);
    expect(bySeverity(guide, verdicts).map((v) => v.finding)).toEqual(["base", "F9"]);
  });
});

import { combosOf, techsOf, type Stack } from "./stack";
import { addresses, emptyTarget, missing } from "./targets";

describe("targets", () => {
  it("needs a name, one address and the right to test, nothing else", () => {
    const target = emptyTarget();
    expect(missing(target)).toEqual(["name", "address", "authorized"]);
    Object.assign(target, { name: "Test", hosts: " 10.0.0.1 \n\n10.0.0.2", authorized: true });
    expect(missing(target)).toEqual([]);
    expect(addresses(target)).toEqual(["10.0.0.1", "10.0.0.2"]);
  });

  it("reads a targets file written by hand, with fields left out", () => {
    const partial = { name: "By hand", apiBase: "http://127.0.0.1:8097", authorized: true } as unknown as ReturnType<typeof emptyTarget>;
    expect(addresses(partial)).toEqual(["http://127.0.0.1:8097"]);
    expect(missing(partial)).toEqual([]);
  });
});

describe("stack", () => {
  const text = { en: "x", fr: "x" };
  const stack: Stack = {
    enums: {}, layers: [],
    technologies: ["apigee", "jwt", "oidc"].map((id) => ({ id, label: id, layer: "l", adds: text })),
    combos: [{ id: "c1", needs: [["apigee"], ["jwt", "oidc"]], title: text, why: text }],
  };
  it("proposes a chain only when its technologies meet", () => {
    expect(combosOf(stack, [])).toEqual([]);
    expect(combosOf(stack, ["apigee"])).toEqual([]);
    expect(combosOf(stack, ["apigee", "oidc"]).map((c) => c.id)).toEqual(["c1"]);
    expect(techsOf(stack, ["jwt", "unknown"]).map((tech) => tech.id)).toEqual(["jwt"]);
  });
});

import { fixesInContext, stateText, ticketText } from "./tickets";
import type { Ticket } from "./types";

describe("tickets", () => {
  const withFix: Guides = JSON.parse(JSON.stringify(guides));
  withFix.en.groups.base.fixBy = { keycloak: "Turn the option on in the realm.", tomcat: "Set the valve." };
  const guide = buildGuide(withFix, "en");
  const say = (key: Parameters<typeof translate>[1], values?: Record<string, string | number>) => translate("en", key, values);
  const ticket: Ticket = {
    id: "r0123456789ab", subject: "tone", finding: "base", name: "no token: 401", state: "open", severity: "critical",
    since: "2026-02-01T09:00:00", sinceRun: "20260201-090000", firstFailed: "2026-02-01T09:00:00", failedRuns: 2, comebacks: 0,
    history: [{ state: "open", at: "2026-02-01T09:00:00", run: "20260201-090000" }],
    owner: "identity team", due: "2026-02-05", note: "", updated: "", overdue: false, after: null, retestOf: "20260201-090000",
    before: { run: "20260201-090000", at: "2026-02-01T09:00:00", kind: "campaign", ok: false, detail: "answered 200", stack: ["keycloak"],
              evidence: [{ id: "e2", note: "", method: "GET", url: "https://one.test/api", sent: {}, sentBody: "", status: 200, headers: {}, body: "", ms: 4 }] },
  };
  it("says how a ticket stands", () => {
    expect(stateText(ticket, say, "en")).toMatch(/^open since /);
    expect(stateText({ ...ticket, comebacks: 1 }, say, "en")).toMatch(/^open again since /);
    expect(stateText({ ...ticket, state: "fixed", comebacks: 1 }, say, "en")).toMatch(/^fixed on /);
  });
  it("gives the correction for the products of the target only", () => {
    expect(fixesInContext(ticket, guide)).toEqual(["Turn the option on in the realm."]);
    expect(fixesInContext({ ...ticket, before: null }, guide)).toEqual([]);
  });
  it("writes a ticket a team can paste into its tracker", () => {
    const text = ticketText(ticket, "One", guide, say, "en");
    expect(text.split("\n")[0]).toBe("# [Critical] no token: 401");
    for (const part of ["- Target: One", "- Control family: Login (base)", "- Owner: identity team", "answered 200",
                        "- GET https://one.test/api : 200", "## What to do", "- Turn the option on in the realm.", "## Done when"]) {
      expect(text, part).toContain(part);
    }
    expect(text).not.toContain("Set the valve.");     // a product the target is not made of
    expect(text).not.toMatch(/[\u2013\u2014]/);
    // A ticket whose test is gone still says what to do.
    const bare = ticketText({ ...ticket, before: null, owner: "", due: "" }, "One", guide, say, "en");
    expect(bare).toContain("- Owner: no owner");
    expect(bare).toContain("## What to do");
  });
});

describe("the account of a campaign", () => {
  const exchange = (id: string, method: string, status: number, ms: number): Exchange =>
    ({ id, note: "", method, url: "http://target.test/", sent: {}, sentBody: "", status, headers: {}, body: "", ms });
  const row = (check: string, group: string, layer: string, state: "played" | "skipped", reason = "") =>
    ({ check, group, layer, state, reason, selectedBy: [] });
  const run = {
    id: "r1", at: "2027-01-01T10:00:00", mode: "observe", passed: 2, total: 3, failed: 1, worst: "high", duration: 4,
    version: { commit: "", subject: "", date: "" }, kind: "campaign", target: { id: "t", name: "Target", environment: "lab" },
    verdicts: [
      { finding: "id.jwt.weak", name: "a", ok: false, detail: "", proof: "proven", observed: { code: "X", values: { sent: 51, control: { label: "EXCHANGE", with: {} } } } },
      { finding: "id.jwt.weak", name: "b", ok: true, detail: "" },
      { finding: "host.files", name: "c", ok: true, detail: "", observed: { code: "Y", values: { control: { label: "EXCHANGE", with: {} } } } },
    ],
    limits: [{ finding: "front.direct", name: "d", held: false, detail: "" }, { finding: "host.files", name: "e", held: true, detail: "" }],
    proof: { proven: 1, signal: 0, declared: 0, present: 0 }, coverage: { played: 3, applicable: 5 }, previous: null, next: null, changes: null,
    campaign: {
      steering: "pseudo", layers: ["identity", "hosting", "front", "model"],
      plan: [row("identity.weak", "id.jwt.weak", "identity", "played"), row("identity.weak2", "id.jwt.weak", "identity", "played"),
             row("hosting.files", "host.files", "hosting", "played"), row("front.direct", "front.direct", "front", "played"),
             row("front.host", "front.host", "front", "skipped", "needs:route"), row("ai.entry", "ai.chat.entry", "ai", "skipped", "not_in_context"),
             row("ai.bounds", "ai.chat.bounds", "ai", "skipped", "not_in_context"),
             row("database.store", "db.store", "database", "skipped", "stopped_by_target")],
      stack: { declared: [], discovered: [] }, facts: [], notes: [], capabilities: [], chains: [], requests: 8,
      profile: { name: "standard", rate: 5, cap: 200, window: { text: "", opens: "", closes: "" }, source: "", authorization: "", contact: "",
                 origin: "inside", destructive: false, userAgent: "", brake: { on: true, stopAt: 10 }, accounts: [] },
      evidence: [exchange("e1", "GET", 200, 4), exchange("e2", "GET", 401, 2), exchange("e3", "GET", 401, 6), exchange("e4", "POST", 403, 8),
                 exchange("e5", "GET", 418, 10), exchange("e6", "GET", 0, 0), exchange("e7", "TLS", 1, 30), exchange("e8", "GET", 503, 12)],
    },
  } as unknown as RunDetail;

  it("counts one group once, under the worst of what its checks said, in the order of the layers", () => {
    expect(byLayer(run)).toEqual([
      { layer: "identity", failed: 1, limit: 0, held: 0, skipped: 0 },
      { layer: "hosting", failed: 0, limit: 0, held: 1, skipped: 0 },
      { layer: "front", failed: 0, limit: 1, held: 0, skipped: 1 },
      // A layer the campaign named and played nothing of is left out; one it did not name comes last.
      { layer: "ai", failed: 0, limit: 0, held: 0, skipped: 2 },
      // A check the target cut off is not conclusive: it was not left aside.
      { layer: "database", failed: 0, limit: 1, held: 0, skipped: 0 },
    ]);
    expect(unjudgedOf(run)).toBe(1);
  });
  it("sorts the answers of the target by kind, a handshake and a silence apart", () => {
    expect(answers(run.campaign!.evidence)).toEqual([
      { answer: "2xx", count: 1 }, { answer: "401", count: 2 }, { answer: "403", count: 1 }, { answer: "4xx", count: 1 },
      { answer: "5xx", count: 1 }, { answer: "tls", count: 1 }, { answer: "none", count: 1 }]);
    expect(methods(run.campaign!.evidence)).toEqual([{ method: "GET", count: 6 }, { method: "POST", count: 1 }]);
  });
  it("measures the pace against the declared profile, and the answer time on the answers only", () => {
    expect(timing(run)).toEqual({ seconds: 4, requests: 8, rate: 2, declared: 5, capShare: 4, median: 6, p95: 12 });
    expect(timing({ ...run, duration: null }).rate).toBeNull();
  });
  it("gives the headline as counts and what they are counts of, never a score", () => {
    // One check said a limit with no verdict, one was cut by the target: both are not conclusive.
    expect(headlineOf(run)).toEqual({ proven: 1, signal: 0, other: 0, open: 1, cut: 1, played: 3, applicable: 5 });
    expect(headlineOf({ ...run, proof: { proven: 0, signal: 2, declared: 3, present: 1 } }).other).toBe(4);
  });
  it("splits a verdict in its attack and its control, and keeps the rest as the verdict", () => {
    const shot = (id: string, status: number) => ({ label: "EXCHANGE", with: { id, status, bytes: 17, sha256: "ab12" } });
    const verdict = { observed: { code: "FORGED_TOKENS_ACCEPTED", values: { sent: 51, control: shot("e3", 401), attack: [shot("e1", 200), shot("e9", 200)] } },
                      evidence: ["e1", "e3"] };
    const sides = sidesOf(verdict, run.campaign!.evidence);
    // An exchange the run did not keep is left out: nothing is drawn that cannot be shown.
    expect(sides.attack.map((side) => [side.exchange.id, side.shot?.sha256])).toEqual([["e1", "ab12"]]);
    expect(sides.control.map((side) => [side.exchange.id, side.exchange.status])).toEqual([["e3", 401]]);
    expect(sides.rest).toEqual({ code: "FORGED_TOKENS_ACCEPTED", values: { sent: 51 } });
    // A verdict that names no attack shows the exchanges it kept, without its control.
    const read = sidesOf({ observed: { code: "PATHS_ANSWER", values: { control: shot("e2", 401) } }, evidence: ["e2", "e4"] }, run.campaign!.evidence);
    expect(read.attack.map((side) => side.exchange.id)).toEqual(["e4"]);
    // A verdict read on one answer has no control: the page says so, it invents none.
    expect(sidesOf({ observed: { code: "KEYS_LISTED", values: { listed: ["heapdump"] } }, evidence: ["e1"] }, run.campaign!.evidence).control).toEqual([]);
    expect(sidesOf({ observed: null }, []).rest).toBeNull();
  });
  it("gathers what a run holds about one group, and what would lift a limit", () => {
    const weak = findingOf(run, "id.jwt.weak");
    expect([weak.failed.length, weak.held.length, weak.open.length, weak.cut, weak.layer]).toEqual([1, 1, 0, 0, "identity"]);
    expect([findingOf(run, "front.direct").open.length, findingOf(run, "host.files").said.length, findingOf(run, "db.store").cut]).toEqual([1, 1, 1]);
    expect(liftOf("STOPPED_BY_TARGET")).toBe("advice.stopped");
    // A code with no known condition shows none.
    expect(liftOf("CATCH_ALL_SERVER")).toBeUndefined();
    expect(liftOf(null)).toBeUndefined();
  });
  it("says what a group tried from what its checks saw, and why checks were left aside", () => {
    expect(tried(run)).toEqual([{ group: "id.jwt.weak", sent: 51, control: true }, { group: "host.files", sent: 0, control: true }]);
    expect(asideByReason(run)).toEqual([{ reason: "not_in_context", count: 2 }, { reason: "needs", count: 1 }, { reason: "stopped_by_target", count: 1 }]);
  });
});
