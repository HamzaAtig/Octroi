import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ArrowLeft, Play, Printer, RotateCcw } from "lucide-react";
import { post } from "../lib/api";
import { usePrefs } from "../lib/prefs";
import { bySeverity, useGuide } from "../lib/guide";
import { useData } from "../lib/useData";
import { clock, dateTime, duration } from "../lib/format";
import { stoppedOf, unjudgedOf, type Tone } from "../lib/posture";
import type { MessageKey } from "../lib/messages";
import type { ProofLevel, RunDetail } from "../lib/types";
import { said, useStack } from "../lib/stack";
import { answers, asideByReason, byLayer, groupsOf, methods, outcomeOf, timing, tried, OUTCOMES, type Outcome } from "../lib/account";
import Exchanges from "../components/Exchanges";
import { Seen } from "../components/Seen";
import { decisionText } from "../components/Trace";
import { CountBars, StateBars, type StatePart } from "../components/bars";
import { Button, Failed, Loading, Mark, Notice, PageHeader, Panel, SeverityBadge, Stat, SubjectText, type MarkKind } from "../components/ui";
import { ChainList, Field, Frameworks, References } from "./RunReport";

// The account of one campaign, from the first declaration to the retest. Nine sections, always in the
// same order. Each one reads what the run kept: the page adds no finding of its own.

const SECTIONS = ["context", "discovery", "tested", "tried", "worked", "references", "paths", "open", "fix"] as const;
type SectionName = typeof SECTIONS[number];
const LOOK: Record<Outcome, { tone: Tone; mark: MarkKind }> = {
  failed: { tone: "danger", mark: "diamond" }, limit: { tone: "warn", mark: "triangle" },
  held: { tone: "success", mark: "check" }, skipped: { tone: "muted", mark: "dot" },
};
const PROOFS: ProofLevel[] = ["proven", "signal", "declared", "present"];

function Section({ name, children }: { name: SectionName; children: ReactNode }) {
  const { t } = usePrefs();
  return (
    <section id={`account-${name}`} className="bg-lab-surface border border-lab-border rounded-md scroll-mt-4">
      <div className="px-4 py-2.5 border-b border-lab-border">
        <h2 className="text-sm font-semibold text-lab-ink">
          <span className="text-lab-muted tabular-nums">{SECTIONS.indexOf(name) + 1}. </span>{t(`account.${name}.title` as MessageKey)}
        </h2>
        <p className="mt-0.5 text-xs text-lab-muted">{t(`account.${name}.hint` as MessageKey)}</p>
      </div>
      <div className="p-4 space-y-4">{children}</div>
    </section>
  );
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <h3 className="mb-1.5 text-xs font-medium text-lab-muted">{title}</h3>
      <div className="text-lab-ink2">{children}</div>
    </div>
  );
}

export default function CampaignAccount() {
  const { id } = useParams();
  const { t, lang } = usePrefs();
  const guide = useGuide();
  const stack = useStack();
  const navigate = useNavigate();
  const { data: run, error, reload } = useData<RunDetail>(id ? `/api/runs/${id}` : null);
  const [asking, setAsking] = useState(false);
  const [refused, setRefused] = useState(false);

  if (error === 404) return <Notice tone="warn">{t("run.notfound")}</Notice>;
  if (error !== null) return <Failed onRetry={reload} />;
  if (!run || !guide.ready) return <Loading />;
  const campaign = run.campaign;
  if (!campaign) {
    return (
      <>
        <PageHeader title={t("account.title")}><Link to={`/runs/${run.id}`}><Button><ArrowLeft size={14} aria-hidden="true" />{t("account.back")}</Button></Link></PageHeader>
        <Notice tone="warn">{t("account.battery")}</Notice>
      </>
    );
  }

  // Plays again what failed, or only what the target had stopped, then shows the run in progress.
  const again = async (what: "retestOf" | "resumeOf") => {
    if (!run.target) return;
    setAsking(true);
    setRefused(false);
    try {
      await post("/api/launch", { mode: "campaign", target: run.target.id, [what]: run.id });
      navigate("/launch");
    } catch {
      setRefused(true);
      setAsking(false);
    }
  };

  const profile = campaign.profile;
  const time = timing(run);
  const stopped = stoppedOf(run);
  const groups = groupsOf(run);
  const layers = byLayer(run);
  const evidence = campaign.evidence;
  const played = campaign.plan.filter((row) => row.state === "played");
  const aside = campaign.plan.filter((row) => row.state === "skipped");
  const failed = bySeverity(guide, run.verdicts);
  const failedGroups = [...new Set(failed.map((v) => v.finding))];
  const openLimits = run.limits.filter((m) => !m.held);
  const cited = [...new Set([...failedGroups, ...openLimits.map((m) => m.finding)])];
  const decisions = campaign.decisions ?? [];
  const asked = { human: played.filter((row) => row.by === "human").length, llm: played.filter((row) => row.by === "llm").length };
  const attempts = tried(run);
  const variants = attempts.filter((row) => row.sent > 0);
  const brake = (campaign.journal ?? []).filter((event) => event.code.startsWith("brake_"));
  const started = campaign.journal?.find((event) => event.code === "started")?.at;
  const finished = campaign.journal?.find((event) => event.code === "finished")?.at;
  const techs = [...campaign.stack.declared, ...campaign.stack.discovered];
  const tech = (techId: string) => { const found = stack.technologies.find((item) => item.id === techId); return found ? said(found.label, lang) : techId; };
  const steer: MessageKey = campaign.steering === "human" ? "steer.hitl" : campaign.steering === "llm" ? "steer.llm" : "steer.auto";
  const reason = (text: string) => text.startsWith("needs:")
    ? t("campaign.plan.missing", { what: text.slice(6).split(",").map((need) => t(`need.${need}` as MessageKey)).join(", ") })
    : t(`reason.${text || "not_chosen"}` as MessageKey);
  const or = (value: string) => value || t("profile.none");
  const part = (outcome: Outcome, count: number): StatePart =>
    ({ key: outcome, label: t(`account.outcome.${outcome}` as MessageKey), count, ...LOOK[outcome] });
  const go = (name: SectionName) => document.getElementById(`account-${name}`)?.scrollIntoView({ behavior: "smooth", block: "start" });

  return (
    <>
      <PageHeader title={t("account.title")}
                  subtitle={t("account.subtitle", { target: run.target?.name ?? "", date: dateTime(run.at, lang) })}>
        <span className="flex items-center gap-2 print:hidden">
          <Link to={`/runs/${run.id}`}><Button><ArrowLeft size={14} aria-hidden="true" />{t("account.back")}</Button></Link>
          <Button onClick={() => window.print()}><Printer size={14} aria-hidden="true" />{t("account.print")}</Button>
        </span>
      </PageHeader>
      {refused && <div className="mb-4"><Notice tone="warn">{t("run.retest.refused")}</Notice></div>}

      {/* How the campaign ran and what it cost: the first thing to know before reading a result. */}
      <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-3 mb-4">
        <Stat label={t("account.mode")} hint={t(`${steer}.text` as MessageKey)}>
          <div className="mt-1 text-lg font-semibold text-lab-ink">{t(steer)}</div>
        </Stat>
        <Stat label={t("account.profile")}
              hint={profile ? `${t("profile.rate.value", { n: profile.rate })} · ${t("profile.cap.value", { n: profile.cap })}` : undefined}>
          <div className="mt-1 text-lg font-semibold text-lab-ink">{profile ? t(`profile.${profile.name}` as MessageKey) : t("profile.none")}</div>
        </Stat>
        <Stat label={t("account.time")} value={duration(run.duration, lang)}
              hint={started && finished ? t("account.time.span", { start: clock(started, lang), end: clock(finished, lang) }) : dateTime(run.at, lang)} />
        <Stat label={t("account.requests")} value={time.requests}
              hint={[time.rate !== null && time.declared !== null ? t("account.requests.rate", { rate: time.rate, declared: time.declared }) : "",
                     time.capShare !== null ? t("account.requests.cap", { share: time.capShare }) : ""].filter(Boolean).join(" · ") || undefined} />
      </div>

      <Panel title={t("account.glance")} hint={t("account.glance.hint")} className="mb-4">
        <div className="grid lg:grid-cols-2 gap-x-8 gap-y-6">
          <figure>
            <figcaption className="mb-2 text-sm font-medium text-lab-ink">{t("account.chart.layers")}</figcaption>
            <StateBars legend={OUTCOMES.map((outcome) => part(outcome, 0))}
                       rows={layers.map((row) => ({ key: row.layer, label: guide.layer(row.layer), parts: OUTCOMES.map((outcome) => part(outcome, row[outcome])) }))} />
          </figure>
          <div className="space-y-6">
            <figure>
              <figcaption className="mb-2 text-sm font-medium text-lab-ink">{t("account.chart.proof")}</figcaption>
              {run.failed === 0 ? <p className="text-lab-ink2">{t(stopped ? "account.worked.none.stopped" : "account.worked.none")}</p>
                : <CountBars rows={PROOFS.map((level) => ({ key: level, label: t(`account.proof.${level}` as MessageKey), count: run.proof[level] ?? 0 }))} />}
            </figure>
            <figure>
              <figcaption className="mb-2 text-sm font-medium text-lab-ink">{t("account.chart.answers")}</figcaption>
              <CountBars rows={answers(evidence).map((row) => ({ key: row.answer, label: t(`account.answer.${row.answer}` as MessageKey), count: row.count }))} />
              {time.median !== null && time.p95 !== null && (
                <p className="mt-2 text-xs text-lab-muted">{t("account.chart.latency", { median: time.median, p95: time.p95 })}</p>
              )}
            </figure>
          </div>
        </div>
      </Panel>

      <nav aria-label={t("account.toc")} className="mb-4 flex flex-wrap gap-1.5 print:hidden">
        {SECTIONS.map((name, index) => (
          <button key={name} type="button" onClick={() => go(name)}
                  className="px-2 py-1 border border-lab-border rounded text-xs text-lab-ink2 hover:bg-lab-surface hover:text-lab-ink">
            <span className="text-lab-muted tabular-nums">{index + 1}. </span>{t(`account.${name}.title` as MessageKey)}
          </button>
        ))}
      </nav>

      <div className="space-y-4">
        <Section name="context">
          <dl className="space-y-2">
            <Field label={t("draft.target")}><SubjectText run={run} /></Field>
            <Field label={t("context.layers")}>{campaign.layers.map((layer) => guide.layer(layer)).join(", ")}</Field>
            <Field label={t("context.declared")}>{campaign.stack.declared.map(tech).join(", ") || t("common.none")}</Field>
            {profile && <>
              <Field label={t("profile.authorization")}>{or(profile.authorization)}</Field>
              <Field label={t("profile.window")}>
                {profile.window.opens || profile.window.closes ? `${or(profile.window.opens)} → ${or(profile.window.closes)}` : t("profile.window.open")}
                {profile.window.text && <span className="block text-xs text-lab-muted">{profile.window.text}</span>}
              </Field>
              <Field label={t("profile.contact")}>{or(profile.contact)}</Field>
              <Field label={t("profile.source")}>{or(profile.source)}</Field>
              <Field label={t("profile.userAgent")}>{profile.userAgent}</Field>
              <Field label={t("profile.brake")}>{profile.brake.on ? t("profile.brake.on", { n: profile.brake.stopAt }) : t("profile.brake.off")}</Field>
              <Field label={t("account.context.accounts")}>
                {profile.accounts.length ? profile.accounts.map((account) => `${account.name} (${account.role})`).join(", ") : t("profile.none")}
              </Field>
              <Field label={t("account.context.scope")}>
                {t(profile.origin === "outside" ? "targets.origin.outside" : "targets.origin.inside")}.{" "}
                {t(profile.destructive ? "account.context.writes.yes" : "account.context.writes.no")}
              </Field>
            </>}
          </dl>
        </Section>

        <Section name="discovery">
          <dl className="space-y-2">
            <Field label={t("context.discovered")}>
              {campaign.stack.discovered.length === 0 ? t("context.discovered.none") : (
                <><span className="text-lab-ink">{campaign.stack.discovered.map(tech).join(", ")}</span>
                  <span className="block text-xs text-lab-muted">{t("context.discovered.hint")}</span></>
              )}
            </Field>
          </dl>
          <Part title={t("account.discovery.facts")}>
            {campaign.facts.length === 0 ? t("account.discovery.none") : (
              <ul className="space-y-2">
                {campaign.facts.map((fact, index) => (
                  <li key={index}>
                    <span className="text-lab-ink">{t(`fact.${fact.kind}` as MessageKey, { value: fact.value })}</span>
                    {fact.technology && <span className="text-xs text-lab-muted"> · {tech(fact.technology)} ({t(fact.declared ? "trace.declared" : "trace.notdeclared")})</span>}
                    <div className="text-sm"><Exchanges ids={fact.evidence} evidence={evidence} /></div>
                  </li>
                ))}
              </ul>
            )}
          </Part>
          {campaign.notes.length > 0 && (
            <Part title={t("context.notes")}>
              <ul className="space-y-0.5">{campaign.notes.map((note, index) => <li key={index}>{t(`note.${note.code}` as MessageKey, { about: note.about })}</li>)}</ul>
            </Part>
          )}
        </Section>

        <Section name="tested">
          <p className="text-lab-ink">
            {t("account.tested.text", { checks: played.length, groups: new Set(played.map((row) => row.group)).size,
                                        layers: new Set(played.map((row) => row.layer)).size, skipped: aside.length })}
          </p>
          <Part title={t("account.tested.order")}>
            <ol className="space-y-2">
              {layers.map((row, index) => (
                <li key={row.layer} className="grid md:grid-cols-[11rem_1fr] gap-x-4 gap-y-1">
                  <span className="text-lab-ink"><span className="text-lab-muted tabular-nums">{index + 1}. </span>{guide.layer(row.layer)}</span>
                  <ul className="flex flex-wrap gap-x-3 gap-y-1 text-sm">
                    {groups.filter((group) => group.layer === row.layer).map(({ group }) => {
                      const outcome = outcomeOf(run, group);
                      return (
                        <li key={group} className="inline-flex items-center gap-1.5">
                          <Mark kind={LOOK[outcome].mark} tone={LOOK[outcome].tone} size={9} label={t(`account.outcome.${outcome}` as MessageKey)} />
                          {guide.group(group).title}
                        </li>
                      );
                    })}
                  </ul>
                </li>
              ))}
            </ol>
          </Part>
          <Part title={t("account.tested.decided")}>
            {decisions.length === 0 && asked.human + asked.llm === 0 ? t("account.tested.engine") : (
              <ul className="space-y-0.5">
                {decisions.map((decision, index) => (
                  <li key={index}><span className="text-lab-muted">{t(`trace.actor.${decision.actor}` as MessageKey)} : </span>{decisionText(t, decision)}</li>
                ))}
                {asked.human + asked.llm > 0 && <li>{t("account.tested.asked", asked)}</li>}
              </ul>
            )}
          </Part>
          <Part title={t("account.tested.aside")}>
            {aside.length === 0 ? t("account.tested.aside.none") : (
              <ul className="space-y-1">
                {aside.slice(0, 20).map((row) => (
                  <li key={row.check} className="flex items-start gap-2">
                    <span className="mt-1"><Mark kind="dash" tone="muted" /></span>
                    <span><span className="text-lab-ink">{guide.group(row.group).title}</span> : {reason(row.reason)}</span>
                  </li>
                ))}
                {aside.length > 20 && <li className="text-lab-muted">+ {aside.length - 20}</li>}
              </ul>
            )}
          </Part>
        </Section>

        <Section name="tried">
          <dl className="space-y-2">
            <Field label={t("account.requests")}>{time.requests}</Field>
            <Field label={t("account.tried.methods")}>{methods(evidence).map((row) => `${row.method} ${row.count}`).join(" · ") || t("common.none")}</Field>
            <Field label={t("account.tried.controls")}>{t("account.tried.controls.text", { n: attempts.filter((row) => row.control).length })}</Field>
          </dl>
          <Part title={t("account.tried.variants")}>
            {variants.length === 0 ? t("account.tried.variants.none")
              : <CountBars rows={variants.map((row) => ({ key: row.group, label: guide.group(row.group).title, count: row.sent, hint: `${guide.group(row.group).title} : ${row.sent}` }))} />}
          </Part>
          <Part title={t("account.tried.stopped")}>
            {!stopped && brake.length === 0 ? t("account.tried.nostop") : (
              <ul className="space-y-1">
                {brake.map((event, index) => (
                  <li key={index} className="flex items-start gap-2">
                    <span className="mt-1"><Mark kind="triangle" tone="warn" /></span>
                    <span><span className="text-lab-muted tabular-nums">{clock(event.at, lang)} </span>{t(`journal.${event.code}` as MessageKey, { n: event.streak ?? event.requests ?? 0 })}</span>
                  </li>
                ))}
                {campaign.notes.filter((note) => note.code === "stopped_by_target").map((note, index) => (
                  <li key={`note${index}`} className="flex items-start gap-2">
                    <span className="mt-1"><Mark kind="triangle" tone="warn" /></span>
                    <span>{t("note.stopped_by_target", { about: note.about })}</span>
                  </li>
                ))}
              </ul>
            )}
          </Part>
        </Section>

        <Section name="worked">
          {failedGroups.length === 0 ? <p className="text-lab-ink2">{t(stopped ? "account.worked.none.stopped" : "account.worked.none")}</p> : (
            <ol className="space-y-5">
              {failedGroups.map((tag) => {
                const group = guide.group(tag);
                const mine = failed.filter((v) => v.finding === tag);
                const gains = [...new Set(campaign.capabilities.filter((c) => c.by === tag).map((c) => c.id))];
                return (
                  <li key={tag} className="border-l-2 border-lab-danger pl-4">
                    <div className="flex flex-wrap items-center gap-2 mb-2">
                      <span className="font-medium text-lab-ink">{group.title}</span>
                      <SeverityBadge severity={group.severity} />
                    </div>
                    <dl className="space-y-2">
                      <Field label={t("team.failed")}>
                        <ul className="space-y-2">
                          {mine.map((one) => (
                            <li key={one.name}>
                              <div className="text-lab-ink">{guide.check(one.name)}
                                {one.proof && <span className="text-xs text-lab-muted"> · {t(`account.proof.${one.proof}` as MessageKey)}</span>}
                              </div>
                              <div className="mt-1 text-sm text-lab-ink2"><Seen row={one} /></div>
                            </li>
                          ))}
                        </ul>
                      </Field>
                      <Field label={t("team.proof")}><Exchanges ids={mine.flatMap((one) => one.evidence ?? [])} evidence={evidence} /></Field>
                      {gains.length > 0 && <Field label={t("account.worked.gain")}>{gains.map((gain) => guide.capability(gain)).join(" · ")}</Field>}
                    </dl>
                  </li>
                );
              })}
            </ol>
          )}
        </Section>

        <Section name="references">
          {cited.length === 0 ? (
            <p className="text-lab-ink2">{t("account.references.none")} <Link to="/references" className="underline decoration-lab-border">{t("nav.references")}</Link></p>
          ) : (
            <ul className="space-y-4">
              {cited.map((tag) => (
                <li key={tag}>
                  <div className="mb-1.5 font-medium text-lab-ink">{guide.group(tag).title}</div>
                  <dl className="space-y-2">
                    <Frameworks guide={guide} tag={tag} />
                    <Field label={t("team.read")}><References guide={guide} tag={tag} /></Field>
                  </dl>
                </li>
              ))}
            </ul>
          )}
        </Section>

        <Section name="paths">
          <Part title={t("decider.gains")}>
            {campaign.capabilities.length === 0 ? t("account.paths.none") : (
              <ul className="space-y-2">
                {[...new Set(campaign.capabilities.map((c) => c.id))].map((capability) => (
                  <li key={capability} className="flex items-start gap-2">
                    <span className="mt-1"><Mark kind="diamond" tone="danger" /></span>
                    <span><span className="text-lab-ink">{guide.capability(capability)}</span>
                      <span className="block text-xs text-lab-muted">
                        {t("decider.gains.by")} : {[...new Set(campaign.capabilities.filter((c) => c.id === capability).map((c) => guide.group(c.by).title))].join(", ")}
                      </span></span>
                  </li>
                ))}
              </ul>
            )}
          </Part>
          <Part title={t("chains.title")}>
            {campaign.chains.length === 0 ? t("chains.none") : <ChainList chains={campaign.chains} guide={guide} />}
          </Part>
        </Section>

        <Section name="open">
          <p className="text-lab-ink">{t("account.open.coverage", { played: run.coverage.played, applicable: run.coverage.applicable })}</p>
          {stopped && <Notice tone="warn">{t("report.stopped", { n: unjudgedOf(run) })}</Notice>}
          <Part title={t("account.open.limits")}>
            {openLimits.length === 0 ? t("account.open.limits.none") : (
              <ul className="space-y-2">
                {openLimits.slice(0, 20).map((limit) => (
                  <li key={limit.finding + limit.name} className="flex items-start gap-2">
                    <span className="mt-1"><Mark kind="triangle" tone="warn" /></span>
                    <span className="min-w-0"><span className="text-lab-ink">{guide.group(limit.finding).title}</span> : {guide.check(limit.name)}
                      <span className="block text-sm"><Seen row={limit} /></span></span>
                  </li>
                ))}
                {openLimits.length > 20 && <li className="text-lab-muted">+ {openLimits.length - 20}</li>}
              </ul>
            )}
          </Part>
          {aside.length > 0 && (
            <Part title={t("account.open.aside")}>
              <CountBars rows={asideByReason(run).map((row) => ({ key: row.reason, label: t(`reason.${row.reason}` as MessageKey), count: row.count,
                                                                  hint: `${t(`reason.${row.reason}` as MessageKey)} : ${row.count}` }))} />
            </Part>
          )}
          <p className="text-lab-muted">{t("posture.caveat.campaign")}</p>
        </Section>

        <Section name="fix">
          {failedGroups.length === 0 ? <p className="text-lab-ink2">{t("team.tofix.none")}</p> : (
            <ol className="space-y-4">
              {failedGroups.map((tag) => {
                const group = guide.group(tag);
                const mine = Object.entries(group.fixBy).filter(([techId]) => techs.includes(techId)).map(([, text]) => text);
                return (
                  <li key={tag} className="border-l-2 border-lab-border pl-4">
                    <div className="mb-1.5 font-medium text-lab-ink">{group.title}</div>
                    <dl className="space-y-2">
                      <Field label={t("team.fix")}><span className="text-lab-ink">{group.fix}</span></Field>
                      {mine.length > 0 && <Field label={t("team.fix.context")}><ul className="space-y-1 text-lab-ink">{mine.map((text) => <li key={text}>{text}</li>)}</ul></Field>}
                    </dl>
                  </li>
                );
              })}
            </ol>
          )}
          {campaign.retest && (
            <p className="text-lab-ink">
              {t("account.fix.retest", { fixed: campaign.retest.fixed.length, open: campaign.retest.open.length, aside: campaign.retest.notReplayed.length })}
            </p>
          )}
          <p className="text-lab-muted">{t("account.fix.rule")}</p>
          <div className="flex flex-wrap items-center gap-2 print:hidden">
            {run.target && run.failed > 0 && <Button onClick={() => again("retestOf")} disabled={asking}><RotateCcw size={14} aria-hidden="true" />{t("run.retest")}</Button>}
            {run.target && stopped && <Button onClick={() => again("resumeOf")} disabled={asking}><Play size={14} aria-hidden="true" />{t("run.resume")}</Button>}
            <Link to="/remediation"><Button>{t("tickets.overview")}</Button></Link>
          </div>
        </Section>
      </div>
    </>
  );
}
