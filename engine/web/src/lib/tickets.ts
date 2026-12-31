import type { Guide } from "./guide";
import type { MessageKey } from "./messages";
import { dateTime, day } from "./format";
import type { Lang, Ticket } from "./types";

type Translate = (key: MessageKey, values?: Record<string, string | number>) => string;

/** How a ticket stands, in words: open, open again after a correction, or fixed. */
export function stateText(ticket: Ticket, t: Translate, lang: Lang): string {
  const key = ticket.state === "fixed" ? "tickets.state.fixed" : ticket.comebacks > 0 ? "tickets.state.reopened" : "tickets.state.open";
  return t(key, { date: dateTime(ticket.since, lang) });
}

/** The correction in the words of the products the target is made of. */
export function fixesInContext(ticket: Ticket, guide: Guide): string[] {
  const techs = ticket.before?.stack ?? [];
  return Object.entries(guide.group(ticket.finding).fixBy).filter(([tech]) => techs.includes(tech)).map(([, text]) => text);
}

/**
 * A ticket as text, to paste into the tracker a team already uses: what was observed, why it
 * matters, the control that should have held, what to do, and what closes it.
 */
export function ticketText(ticket: Ticket, subjectName: string, guide: Guide, t: Translate, lang: Lang): string {
  const group = guide.group(ticket.finding);
  const lines = [
    `# [${t(`severity.${ticket.severity}` as MessageKey)}] ${guide.check(ticket.name)}`,
    "",
    `- ${t("tickets.text.target")}: ${subjectName}`,
    `- ${t("tickets.text.group")}: ${group.title} (${ticket.finding})`,
    `- ${t("tickets.text.state")}: ${stateText(ticket, t, lang)}`,
    `- ${t("tickets.owner")}: ${ticket.owner || t("tickets.owner.none")}`,
    `- ${t("tickets.due")}: ${ticket.due ? day(ticket.due, lang) : t("tickets.due.none")}`,
  ];
  const section = (title: string, body: string[]) => { if (body.some(Boolean)) lines.push("", `## ${title}`, ...body.filter(Boolean)); };
  const before = ticket.before;
  section(t("team.observed"), before ? [
    `${guide.seenLine(before) || t("team.observed.none")} (${t("tickets.test", { date: dateTime(before.at, lang) })}, ${before.run})`,
    ...before.evidence.map((e) => `- ${e.method} ${e.url} : ${e.status === 0 ? t("proof.noanswer") : e.status}`),
  ] : [t("tickets.before.gone")]);
  section(t("team.why"), [group.attack]);
  section(t("team.control"), [group.control]);
  section(t("team.fix"), [group.fix, ...fixesInContext(ticket, guide).map((text) => `- ${text}`)]);
  section(t("team.frameworks"), guide.frameworks(ticket.finding).map((f) => `- ${f.label}: ${f.title}`));
  if (ticket.note) section(t("tickets.note"), [ticket.note]);
  section(t("tickets.text.done"), [t("tickets.text.done.rule")]);
  return lines.join("\n") + "\n";
}
