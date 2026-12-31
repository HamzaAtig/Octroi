import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ChevronDown, ChevronRight, ClipboardCopy, RotateCcw } from "lucide-react";
import { ApiError, post, put } from "../lib/api";
import { usePrefs } from "../lib/prefs";
import { useGuide } from "../lib/guide";
import { useData } from "../lib/useData";
import { dateTime, day } from "../lib/format";
import type { MessageKey } from "../lib/messages";
import { fixesInContext, stateText, ticketText } from "../lib/tickets";
import type { Proof, Ticket, TicketPage } from "../lib/types";
import Exchanges from "../components/Exchanges";
import { Button, Failed, Loading, Notice, PageHeader, Panel, SeverityBadge, Stat, StateWord } from "../components/ui";

const FIELD = "bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink placeholder:text-lab-muted";
type Shown = "open" | "fixed" | "all";

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid md:grid-cols-[11rem_1fr] gap-x-4 gap-y-0.5">
      <dt className="text-xs text-lab-muted md:pt-0.5">{label}</dt>
      <dd className="text-lab-ink2 min-w-0 break-words">{children}</dd>
    </div>
  );
}

/** What one test kept of the check: when, what it saw, and the exchanges behind it. */
function ProofOf({ proof, showDetail }: { proof: Proof; showDetail: boolean }) {
  const { t, lang } = usePrefs();
  return (
    <div className="space-y-1">
      <div>
        <Link to={`/runs/${proof.run}`} className="underline decoration-lab-border">{t("tickets.test", { date: dateTime(proof.at, lang) })}</Link>
        {showDetail && <span className="text-lab-ink"> : {proof.detail || t("team.observed.none")}</span>}
      </div>
      {proof.evidence.length > 0 && <Exchanges ids={proof.evidence.map((e) => e.id)} evidence={proof.evidence} />}
    </div>
  );
}

/** The part of a ticket a person fills in. The state is not in it: only a test changes it. */
function Assignment({ ticket, onSaved }: { ticket: Ticket; onSaved: () => void }) {
  const { t } = usePrefs();
  const [owner, setOwner] = useState(ticket.owner);
  const [due, setDue] = useState(ticket.due);
  const [note, setNote] = useState(ticket.note);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: "success" | "warn"; key: MessageKey } | null>(null);
  const changed = owner !== ticket.owner || due !== ticket.due || note !== ticket.note;

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const saved = await put<Ticket>(`/api/tickets/${ticket.id}?subject=${encodeURIComponent(ticket.subject)}`, { owner, due, note });
      // The fields show what was kept: the server trims a text.
      setOwner(saved.owner);
      setDue(saved.due);
      setNote(saved.note);
      setMessage({ tone: "success", key: "tickets.saved" });
      onSaved();
    } catch (e) {
      // The server names the field it refused, and nothing else.
      const field = e instanceof ApiError && ["owner", "due", "note"].includes(e.field ?? "") ? e.field : "body";
      setMessage({ tone: "warn", key: `tickets.refused.${field}` as MessageKey });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={save} className="mt-3 pt-3 border-t border-lab-border">
      <div className="flex flex-wrap items-end gap-3">
        <label className="flex-1 min-w-[12rem]">
          <span className="block mb-1 text-xs text-lab-muted">{t("tickets.owner")}</span>
          <input type="text" value={owner} maxLength={80} onChange={(e) => setOwner(e.target.value)}
                 placeholder={t("tickets.owner.hint")} className={`${FIELD} w-full`} />
        </label>
        <label>
          <span className="block mb-1 text-xs text-lab-muted">{t("tickets.due")}</span>
          <input type="date" value={due} onChange={(e) => setDue(e.target.value)} className={FIELD} />
        </label>
        <Button type="submit" tone="primary" disabled={busy || !changed}>{t("tickets.save")}</Button>
      </div>
      <label className="block mt-3">
        <span className="block mb-1 text-xs text-lab-muted">{t("tickets.note")}</span>
        <textarea value={note} maxLength={600} rows={2} onChange={(e) => setNote(e.target.value)} className={`${FIELD} w-full`} />
      </label>
      {message && <div className="mt-2" aria-live="polite"><Notice tone={message.tone}>{t(message.key)}</Notice></div>}
    </form>
  );
}

function TicketRow({ ticket, subjectName, opened, onToggle, onSaved }: {
  ticket: Ticket; subjectName: string; opened: boolean; onToggle: () => void; onSaved: () => void;
}) {
  const { t, lang } = usePrefs();
  const guide = useGuide();
  const navigate = useNavigate();
  const group = guide.group(ticket.finding);
  const isOpen = ticket.state === "open";
  const [copied, setCopied] = useState<MessageKey | null>(null);
  const [refused, setRefused] = useState(false);
  const [starting, setStarting] = useState(false);
  const inContext = fixesInContext(ticket, guide);
  const frameworks = guide.frameworks(ticket.finding);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(ticketText(ticket, subjectName, guide, t, lang));
      setCopied("tickets.copied");
    } catch {
      setCopied("tickets.copy.failed");
    }
  };
  // Plays again what failed in the last test that showed this check open, then shows the test in progress.
  const retest = async () => {
    if (!ticket.retestOf) return;
    setStarting(true);
    setRefused(false);
    try {
      await post("/api/launch", { mode: "campaign", target: ticket.subject, retestOf: ticket.retestOf });
      navigate("/launch");
    } catch {
      setRefused(true);
      setStarting(false);
    }
  };

  return (
    <li className="border-t border-lab-border first:border-t-0">
      <button type="button" onClick={onToggle} aria-expanded={opened}
              className="w-full flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 text-left hover:bg-lab-bg focus-visible:bg-lab-bg">
        {opened ? <ChevronDown size={14} aria-hidden="true" className="text-lab-muted" /> : <ChevronRight size={14} aria-hidden="true" className="text-lab-muted" />}
        <SeverityBadge severity={ticket.severity} />
        <span className="flex-1 min-w-[14rem]">
          <span className="text-lab-ink">{guide.check(ticket.name)}</span>
          <span className="block text-xs text-lab-muted">{group.title}</span>
        </span>
        <span className="text-xs text-right">
          <StateWord kind={isOpen ? "diamond" : "check"} tone={isOpen ? "danger" : "success"}>{stateText(ticket, t, lang)}</StateWord>
          <span className="block text-lab-muted">
            {ticket.owner || t("tickets.owner.none")}
            {" · "}
            {!ticket.due ? t("tickets.due.none")
              : ticket.overdue ? <span className="text-lab-danger">{t("tickets.due.late", { date: day(ticket.due, lang) })}</span>
              : t("tickets.due.by", { date: day(ticket.due, lang) })}
          </span>
        </span>
      </button>

      {opened && (
        <div className="pb-4 pl-6">
          <dl className="space-y-2.5">
            <Field label={t("tickets.before")}>
              {ticket.before ? <ProofOf proof={ticket.before} showDetail /> : <span className="text-lab-muted">{t("tickets.before.gone")}</span>}
            </Field>
            <Field label={t("team.why")}>{group.attack}</Field>
            <Field label={t("team.control")}>{group.control}</Field>
            <Field label={t("team.fix")}><span className="text-lab-ink">{group.fix}</span></Field>
            {inContext.length > 0 && (
              <Field label={t("team.fix.context")}>
                <ul className="list-disc pl-4 space-y-1">{inContext.map((text) => <li key={text}>{text}</li>)}</ul>
              </Field>
            )}
            {frameworks.length > 0 && (
              <Field label={t("team.frameworks")}>
                <ul className="space-y-0.5">
                  {frameworks.map((f) => (
                    <li key={f.framework + f.id}>
                      <a href={f.url} target="_blank" rel="noreferrer" className="underline decoration-lab-border">{f.label}</a>
                      <span className="text-lab-muted"> : {f.title}</span>
                    </li>
                  ))}
                </ul>
              </Field>
            )}
            <Field label={t("tickets.after")}>
              {ticket.after ? <ProofOf proof={ticket.after} showDetail={false} /> : <span className="text-lab-muted">{t("tickets.after.pending")}</span>}
            </Field>
            <Field label={t("tickets.history")}>
              <ol className="space-y-0.5">
                {ticket.history.map((step, i) => (
                  <li key={step.run + step.state}>
                    <Link to={`/runs/${step.run}`} className="underline decoration-lab-border">{dateTime(step.at, lang)}</Link>
                    <span> : {t(step.state === "fixed" ? "tickets.history.fixed" : i === 0 ? "tickets.history.opened" : "tickets.history.reopened")}</span>
                  </li>
                ))}
                <li className="text-xs text-lab-muted">
                  {t("ledger.runs", { n: ticket.failedRuns })}{ticket.comebacks > 0 && ` · ${t("ledger.comebacks", { n: ticket.comebacks })}`}
                </li>
              </ol>
            </Field>
          </dl>

          <Assignment ticket={ticket} onSaved={onSaved} />

          <div className="mt-3 flex flex-wrap items-center gap-3">
            <Button onClick={copy}><ClipboardCopy size={14} aria-hidden="true" />{t("tickets.copy")}</Button>
            {ticket.retestOf && (
              <span title={t("tickets.retest.hint")}>
                <Button onClick={retest} disabled={starting}><RotateCcw size={14} aria-hidden="true" />{t("tickets.retest")}</Button>
              </span>
            )}
            {copied && <span className="text-xs text-lab-muted" aria-live="polite">{t(copied)}</span>}
          </div>
          {refused && <div className="mt-2"><Notice tone="warn">{t("tickets.retest.refused")}</Notice></div>}
        </div>
      )}
    </li>
  );
}

export default function Remediation() {
  const { t } = usePrefs();
  // The subject, the filter and the open ticket live in the address: a link leads to one ticket.
  const [params, setParams] = useSearchParams();
  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key);
    setParams(next, { replace: true });
  };
  const shown = (["open", "fixed", "all"].includes(params.get("show") ?? "") ? params.get("show") : "open") as Shown;
  const { data, error, reload } = useData<TicketPage>(`/api/tickets?subject=${encodeURIComponent(params.get("subject") ?? "")}`);

  // A page left open follows the tests: a ticket closes without anyone touching it.
  useEffect(() => {
    const timer = setInterval(reload, 30000);
    return () => clearInterval(timer);
  }, [reload]);

  if (error !== null) return <Failed onRetry={reload} />;
  if (!data) return <Loading />;
  const subject = data.subjects.find((s) => s.id === data.subject);
  const subjectName = !subject ? data.subject : subject.kind === "battery" ? t("targets.lab") : subject.name;
  const items = data.items.filter((ticket) => shown === "all" || ticket.state === shown);

  return (
    <>
      <PageHeader title={t("tickets.title")} subtitle={t("tickets.subtitle")} />

      <Panel className="mb-4">
        <div className="flex flex-wrap items-end gap-3">
          {data.subjects.length > 1 && (
            <label>
              <span className="block mb-1 text-xs text-lab-muted">{t("tickets.subject")}</span>
              <select value={data.subject} onChange={(e) => set({ subject: e.target.value, ticket: "" })} className={`${FIELD} max-w-[16rem]`}>
                {data.subjects.map((s) => <option key={s.id} value={s.id}>{s.kind === "battery" ? t("targets.lab") : s.name}</option>)}
              </select>
            </label>
          )}
          <label>
            <span className="block mb-1 text-xs text-lab-muted">{t("tickets.show")}</span>
            <select value={shown} onChange={(e) => set({ show: e.target.value === "open" ? "" : e.target.value })} className={FIELD}>
              <option value="open">{t("tickets.show.open")}</option>
              <option value="fixed">{t("tickets.show.fixed")}</option>
              <option value="all">{t("tickets.show.all")}</option>
            </select>
          </label>
        </div>
        <div className="mt-4 grid grid-cols-2 md:grid-cols-5 gap-3">
          <Stat label={t("tickets.count.open")} value={data.counts.open} />
          <Stat label={t("tickets.count.overdue")} value={data.counts.overdue} />
          <Stat label={t("tickets.count.unowned")} value={data.counts.unowned} />
          <Stat label={t("tickets.count.reopened")} value={data.counts.reopened} />
          <Stat label={t("tickets.count.fixed")} value={data.counts.fixed} />
        </div>
        <p className="mt-3 text-xs text-lab-muted">{t("tickets.rule")}</p>
      </Panel>

      <Panel>
        {data.items.length === 0 ? <p className="text-lab-muted py-6 text-center">{t("tickets.none")}</p>
          : items.length === 0 ? <p className="text-lab-muted py-6 text-center">{t("tickets.none.filter")}</p> : (
            <ul>
              {items.map((ticket) => (
                <TicketRow key={ticket.id} ticket={ticket} subjectName={subjectName} opened={params.get("ticket") === ticket.id}
                           onToggle={() => set({ ticket: params.get("ticket") === ticket.id ? "" : ticket.id })} onSaved={reload} />
              ))}
            </ul>
          )}
      </Panel>
    </>
  );
}
