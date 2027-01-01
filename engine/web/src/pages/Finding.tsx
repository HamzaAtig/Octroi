import type { ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Wrench } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import { useGuide } from "../lib/guide";
import { useData } from "../lib/useData";
import { dateTime } from "../lib/format";
import { findingOf, liftOf, sidesOf, type Side } from "../lib/finding";
import type { MessageKey } from "../lib/messages";
import type { Limit, RunDetail, Verdict } from "../lib/types";
import { Seen } from "../components/Seen";
import { Button, Failed, Loading, Mark, Notice, PageHeader, Panel, SeverityBadge, StateWord } from "../components/ui";
import { Field, Frameworks, References } from "./RunReport";

/** One exchange of a side: what was sent, what came back, its digest. The full record opens below. */
function ExchangeCard({ side }: { side: Side }) {
  const { t } = usePrefs();
  const { exchange: e, shot } = side;
  return (
    <div className="border border-lab-border rounded bg-lab-bg px-3 py-2 font-mono text-xs text-lab-ink2 break-all">
      <div className="text-lab-ink">{e.method} {e.url}</div>
      <div className="mt-1.5 pt-1.5 border-t border-lab-border text-lab-ink">
        {e.status === 0 ? t("proof.noanswer") : e.method === "TLS" ? t("proof.handshake") : `${t("proof.status")} ${e.status}`}
        <span className="text-lab-muted"> · {e.ms} ms · {e.id}</span>
      </div>
      {shot && shot.sha256 && <div className="text-lab-muted">{t("finding.digest", { bytes: shot.bytes ?? 0, sha: shot.sha256 })}</div>}
      <details className="mt-1">
        <summary className="cursor-pointer font-sans text-lab-ink2 hover:text-lab-ink">{t("finding.full")}</summary>
        <div className="mt-1.5">
          {Object.entries(e.sent).map(([name, value]) => <div key={name}>{name}: {value}</div>)}
          {e.sentBody && <div>{e.sentBody}</div>}
          <div className="mt-1.5 pt-1.5 border-t border-lab-border">
            {Object.entries(e.headers).map(([name, value]) => <div key={name} className="whitespace-pre-wrap">{name}: {value}</div>)}
            {e.body && <div className="mt-1 text-lab-muted">{e.body}</div>}
          </div>
        </div>
      </details>
    </div>
  );
}

function Column({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="text-xs font-semibold text-lab-ink">{title}</div>
      <div className="mb-2 text-xs text-lab-muted">{hint}</div>
      <div className="space-y-2">{children}</div>
    </div>
  );
}

/** The signature of the product: the attack, the neutral exchange it is compared with, and what the
 *  difference says. A limit is shown the same way, with what would lift it in place of a level of proof. */
function Differential({ row, run, failed }: { row: Verdict | Limit; run: RunDetail; failed: boolean }) {
  const { t } = usePrefs();
  const guide = useGuide();
  const sides = sidesOf(row, run.campaign?.evidence ?? []);
  const proof = "proof" in row ? row.proof : undefined;
  const lift = failed ? undefined : liftOf(row.observed?.code);
  // An attack is something sent to make a control fail. A reading of what the target shows is not one.
  const attacked = failed && (proof === "proven" || proof === "signal");
  const limits = guide.group(row.finding).limits;
  return (
    <li className={`border-l-2 pl-4 ${failed ? "border-lab-danger" : "border-lab-warn"}`}>
      <div className="mb-3 flex flex-wrap items-baseline gap-x-2">
        <span className="font-medium text-lab-ink">{guide.check(row.name)}</span>
        {proof && <span className="text-xs text-lab-muted">· {t(`account.proof.${proof}` as MessageKey)}</span>}
      </div>
      {/* The lab battery keeps no exchange: it has no sides to show, and the page does not draw empty ones. */}
      {!run.campaign && <p className="mb-3 text-sm text-lab-muted">{t("finding.battery")}</p>}
      <div className={`grid gap-4 ${run.campaign ? "lg:grid-cols-3" : ""}`}>
        {run.campaign && (
          <Column title={t(attacked ? "finding.attack" : "finding.read")} hint={t(attacked ? "finding.attack.hint" : "finding.read.hint")}>
            {sides.attack.length === 0
              ? <p className="text-sm text-lab-muted">{t("finding.attack.none")}</p>
              : sides.attack.map((side) => <ExchangeCard key={side.exchange.id} side={side} />)}
          </Column>
        )}
        {run.campaign && (
          <Column title={t("finding.control")} hint={t("finding.control.hint")}>
            {sides.control.length === 0
              ? <p className="text-sm text-lab-muted">{t("finding.control.none")}</p>
              : sides.control.map((side) => <ExchangeCard key={side.exchange.id} side={side} />)}
          </Column>
        )}
        <Column title={t("finding.verdict")} hint={t("finding.verdict.hint")}>
          <div className="text-sm text-lab-ink2"><Seen row={{ detail: row.detail, observed: sides.rest }} /></div>
          {row.observed?.code && (
            <div className="text-xs text-lab-muted">{t("finding.code")} : <code className="font-mono text-lab-ink2">{row.observed.code}</code></div>
          )}
          {proof && (
            <div className="text-sm">
              <div className="text-xs text-lab-muted">{t("finding.level")}</div>
              <div className="text-lab-ink">{t(`account.proof.${proof}` as MessageKey)}</div>
              <div className="text-lab-ink2">{t(`finding.level.${proof}` as MessageKey)}</div>
            </div>
          )}
          {!failed && (lift || limits) && (
            <div className="text-sm">
              <div className="text-xs text-lab-muted">{t(lift ? "finding.lift" : "finding.limits")}</div>
              <div className="text-lab-ink2">{lift ? t(lift) : limits}</div>
            </div>
          )}
        </Column>
      </div>
    </li>
  );
}

export default function Finding() {
  const { id, tag = "" } = useParams();
  const { t, lang } = usePrefs();
  const guide = useGuide();
  const { data: run, error, reload } = useData<RunDetail>(id ? `/api/runs/${id}` : null);

  if (error === 404) return <Notice tone="warn">{t("run.notfound")}</Notice>;
  if (error !== null) return <Failed onRetry={reload} />;
  if (!run || !guide.ready) return <Loading />;

  const group = guide.group(tag);
  const rows = findingOf(run, tag);
  const judged = rows.failed.length + rows.held.length;
  const techs = run.campaign ? [...run.campaign.stack.declared, ...run.campaign.stack.discovered] : [];
  const forContext = Object.entries(group.fixBy).filter(([tech]) => techs.includes(tech)).map(([, text]) => text);
  const gains = [...new Set((run.campaign?.capabilities ?? []).filter((c) => c.by === tag).map((c) => c.id))];
  const layer = guide.layer(rows.layer || group.layer);
  const nothing = judged + rows.open.length + rows.said.length + rows.cut === 0;

  return (
    <>
      <PageHeader title={group.title} subtitle={t("finding.subtitle", { layer: layer || t(run.kind === "campaign" ? "draft.target" : "targets.lab"), date: dateTime(run.at, lang) })}>
        <SeverityBadge severity={group.severity} />
        <Link to={`/runs/${run.id}`}><Button><ArrowLeft size={14} aria-hidden="true" />{t("finding.back")}</Button></Link>
        <Link to={`/remediation?subject=${encodeURIComponent(run.target?.id ?? "")}`}><Button><Wrench size={14} aria-hidden="true" />{t("nav.remediation")}</Button></Link>
      </PageHeader>

      {nothing ? <Notice tone="muted">{t("finding.none")}</Notice> : (
        <div className="space-y-4">
          <Panel title={t("finding.failed", { n: rows.failed.length })} hint={rows.failed.length > 0 && run.campaign ? t("finding.replay") : undefined}>
            {rows.failed.length === 0
              ? <StateWord kind={rows.open.length + rows.cut > 0 ? "triangle" : "check"} tone={rows.open.length + rows.cut > 0 ? "warn" : "success"}>{t("finding.nofail")}</StateWord>
              : <ol className="space-y-6">{rows.failed.map((v) => <Differential key={v.name} row={v} run={run} failed />)}</ol>}
          </Panel>

          {rows.open.length + rows.cut > 0 && (
            <Panel title={t("finding.open", { n: rows.open.length + rows.cut })}>
              {rows.cut > 0 && (
                <div className="mb-4 border-l-2 border-lab-warn pl-4">
                  <div className="text-lab-ink">{t("overview.open.cutline", { n: rows.cut })}</div>
                  <p className="mt-1 text-lab-ink2">{t("advice.stopped")}</p>
                </div>
              )}
              <ol className="space-y-6">{rows.open.map((m) => <Differential key={m.name} row={m} run={run} failed={false} />)}</ol>
            </Panel>
          )}

          <Panel title={t("finding.fix")}>
            <dl className="space-y-2">
              <Field label={t("team.why")}>{group.attack}</Field>
              <Field label={t("team.control")}>{group.control}</Field>
              <Field label={t("team.fix")}><span className="text-lab-ink">{group.fix}</span></Field>
              {forContext.length > 0 && (
                <Field label={t("team.fix.context")}><ul className="space-y-1 text-lab-ink">{forContext.map((text) => <li key={text}>{text}</li>)}</ul></Field>
              )}
              {gains.length > 0 && (
                <Field label={t("account.worked.gain")}><ul className="space-y-1">{gains.map((cap) => <li key={cap}>{guide.capability(cap)}</li>)}</ul></Field>
              )}
              <Field label={t("team.read")}><References guide={guide} tag={tag} /></Field>
              <Frameworks guide={guide} tag={tag} />
            </dl>
          </Panel>

          {judged > 0 && (
            <Panel title={t("finding.held", { n: rows.held.length, total: judged })}>
              {rows.held.length === 0 ? <p className="text-lab-muted">{t("team.observed.none")}</p> : (
                <ul className="space-y-1.5">
                  {rows.held.map((v) => (
                    <li key={v.name} className="flex items-start gap-2">
                      <span className="mt-1"><Mark kind="check" tone="success" /></span>
                      <span className="text-lab-ink2">{guide.check(v.name)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          )}
        </div>
      )}
    </>
  );
}
