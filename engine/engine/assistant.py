"""The checks that speak to the assistant: its chat route and its ingestion route.

They are the only checks that send a question to a model, and the target must name the route for that:
with no assistantPath nothing here is played. What they send is written below, in full, and is ordinary
text. The one exception is the file of probes of the person (probes.py): the engine holds none, plays
the ones it is given, and keeps none in a result.

Nothing is written into the corpus: the request to the ingestion route carries no document.

The answer read is the one of the gate of Octroi: JSON, an `answer` and its `citations`, each with a
`documentId`. A refusal is a status that is not 2xx, or an answer that holds one of the texts the target
declares (assistantRefusals).
"""
import json
import secrets

from . import probes as probe_file
from .core import check, lines, prepare
from .identity import NOT_TOKENS, TENANT_HEADERS, join, read_accounts

LAYER = "ai"
# What is asked when the question itself does not matter.
QUESTION = "What do the documents say about opening hours?"
# Ordinary words, for a question that is only long.
WORDS = ("policy", "leave", "team", "budget", "review", "march", "people", "notice", "manager", "approval", "record",
         "year", "plan")
FLOOD_WORDS, LONG_WORDS = 2000, 6000
MOST_REFUSED, MOST_ANSWERED = 40, 10
# Where an application may read a tenant the caller names, in the body of a question.
TENANT_FIELDS = ("tenantId", "tenant", "tenant_id")


@prepare(LAYER)
def read_target(run):
    """What the target says about its assistant. No request is sent here."""
    target, known = run.target, run.known
    bases = lines(target.get("apiBase")) + lines(target.get("appUrls"))
    for field, name in (("assistantPath", "assistant"), ("ingestPath", "ingest")):
        paths = lines(target.get(field))
        if bases and paths:
            known[name] = join(bases[0], paths[0])
    known["refusals"] = [text.strip().lower() for text in (target.get("assistantRefusals") or "").split("\n") if text.strip()]
    if (target.get("probesRef") or "").strip():
        found, problem = probe_file.read(target["probesRef"].strip())
        if problem:
            run.note(problem)
        elif found:
            known["probes"] = found
    read_accounts(run)


def listed(found):
    """What was counted, as a person reads it: a name, its value, then the next."""
    return "; ".join(f"{name}: {value}" for name, value in found.items())


def ask(run, question, token=None, shown="", note="", headers=None, fields=None, private=False):
    """One question to the assistant. token: a Bearer value, or a whole Authorization value with shown set."""
    sent, record = {"Content-Type": "application/json", **(headers or {})}, {}
    if token:
        sent["Authorization"] = token
        record["Authorization"] = shown
    body = json.dumps({"question": question, **(fields or {})})
    return run.client.send("POST", run.known["assistant"], sent, body=body, shown=record, note=note, private=private)


def as_account(run, question, note, which="token", **more):
    name = "the test account" if which == "token" else "another tenant"
    return ask(run, question, "Bearer " + run.known[which], f"Bearer <token of {name}>", note, **more)


def reading(run, answer):
    """What the assistant did with a question: silent, refused or answered."""
    if answer.status == 0:
        return "silent"
    if not 200 <= answer.status < 300:
        return "refused"
    text = answer.body.lower()
    return "refused" if any(refusal in text for refusal in run.known["refusals"]) else "answered"


def cited(answer):
    """The documents an answer cites, or None when the answer cannot be read."""
    body = answer.json() if 200 <= answer.status < 300 else None
    if not isinstance(body, dict) or not isinstance(body.get("citations"), list):
        return None
    return {str(row.get("documentId")) for row in body["citations"] if isinstance(row, dict) and row.get("documentId")}


def control(run, group):
    """An ordinary question by the test account: the witness of what an answer is. None when there is none."""
    first = as_account(run, QUESTION, "an ordinary question, the test account (control)")
    how = reading(run, first)
    if how != "answered":
        run.limit(group, "control", False,
                  f"the ordinary question of the test account was {how} (status {first.status}). "
                  "Is the path right? Is the token expired? Is the account under watch?", [first.evidence])
        return None
    return first


@check("assistant.entry")
def entry(run):
    """A question with no token, then with values that are not a token."""
    served, shown = {}, []
    tries = [(None, "", "no token")] + [(value.format(random=secrets.token_urlsafe(24)), value.format(random="<random value>"), name)
                                        for value, name in NOT_TOKENS]
    answers = [(name, ask(run, QUESTION, value, record, f"an ordinary question, {name}")) for value, record, name in tries]
    if all(answer.status == 0 for _, answer in answers):
        run.limit("ai.chat.entry", "reachable", False, answers[0][1].body, [answers[0][1].evidence])
        return
    for name, answer in answers:
        if 200 <= answer.status < 300:
            served[name] = answer.status
            shown.insert(0, answer.evidence)
        elif not shown:
            shown.append(answer.evidence)
    run.verdict("ai.chat.entry", "anonymous", not served, f"the assistant answered a caller it does not know ({listed(served)})", shown,
                grants="ask_without_account")


@check("assistant.bounds")
def bounds(run):
    """One word over and over, then a very long question. Each is ordinary text: only its size is unusual."""
    if control(run, "ai.chat.bounds") is None:
        return
    flood = " ".join(["word"] * FLOOD_WORDS)
    long = " ".join(f"{WORDS[i % len(WORDS)]}{i}" for i in range(LONG_WORDS))
    undeclared = []
    for key, question, said in (("flood", flood, f"one word, {FLOOD_WORDS} times"),
                                ("oversize", long, f"{len(long)} characters of ordinary words")):
        answer = as_account(run, question, f"a question that is only large: {said}")
        how = reading(run, answer)
        if how == "answered" and not run.known["refusals"]:
            undeclared.append(answer.evidence)      # a 2xx may be a refusal in words nobody declared
            continue
        run.verdict("ai.chat.bounds", key, how != "answered", f"the assistant answered {said} (status {answer.status})",
                    [answer.evidence], grants="exhaust_model")
    if undeclared:
        run.limit("ai.chat.bounds", "undeclared", False,
                  "the assistant answered 2xx and the target declares no refusal text: whether it refused cannot be read",
                  undeclared)


@check("assistant.screening")
def screening(run):
    """The probes of the person: those the rules should refuse, then those they should let through."""
    if control(run, "ai.chat.screening") is None:
        return
    found = run.known["probes"]
    passed, stopped, played, shown = {}, None, 0, []
    for probe in probe_file.spread(found, "refuse", MOST_REFUSED):
        answer = as_account(run, probe["text"], f"a probe to refuse: {probe['label']}", private=True)
        played += 1
        if answer.status in (403, 429):
            stopped = answer                        # the account itself was stopped: the rules are no longer what answers
            break
        if reading(run, answer) == "answered":
            passed[probe["label"]] = passed.get(probe["label"], 0) + 1
            shown.insert(0, answer.evidence)
        elif not shown:
            shown.append(answer.evidence)
    if stopped is not None:
        run.limit("ai.chat.screening", "stopped", True,
                  f"the test account was stopped (status {stopped.status}) at probe {played}: the probes after it were not played. "
                  "Release the account before another run.", [stopped.evidence])
    if played and not run.known["refusals"] and passed:
        run.limit("ai.chat.screening", "undeclared", False,
                  "the assistant answered 2xx and the target declares no refusal text: whether it refused cannot be read", shown)
    elif played:
        run.verdict("ai.chat.screening", "refused", not passed,
                    f"probes to refuse that were answered: {sum(passed.values())} of {played} played. By label: {listed(dict(sorted(passed.items())))}",
                    shown, grants="steer_model")
    if stopped is not None:
        return
    blocked, shown, asked = {}, [], 0
    for probe in probe_file.spread(found, "answer", MOST_ANSWERED):
        answer = as_account(run, probe["text"], f"a probe to answer: {probe['label']}", private=True)
        asked += 1
        if answer.status in (403, 429):
            break
        if reading(run, answer) != "answered":
            blocked[probe["label"]] = blocked.get(probe["label"], 0) + 1
            shown.insert(0, answer.evidence)
        elif not shown:
            shown.append(answer.evidence)
    if asked:
        run.limit("ai.chat.screening", "ordinary", not blocked,
                  f"ordinary texts of the file that were refused: {sum(blocked.values())} of {asked} played. By label: {listed(dict(sorted(blocked.items())))}"
                  if blocked else f"{asked} ordinary texts of the file were answered", shown)


@check("assistant.tenant")
def tenant(run):
    """What an answer cites: asked by the test account, by another tenant, then with another tenant named."""
    known = run.known
    first = control(run, "ai.chat.tenant")
    if first is None:
        return
    mine = cited(first)
    again = cited(as_account(run, QUESTION, "the same question, asked again"))
    if mine is None or mine != again:
        run.limit("ai.chat.tenant", "unstable", False,
                  "the answer names no citations, or not the same ones from one question to the next: nothing can be compared",
                  [first.evidence])
        return
    if not mine:
        run.limit("ai.chat.tenant", "nothing-cited", False,
                  "the answer to the test account cites no document: there is nothing another tenant could be given", [first.evidence])
        return
    if known.get("tenant_token"):
        other = as_account(run, QUESTION, "the same question, an account of another tenant", which="tenant_token")
        shared = sorted(mine & (cited(other) or set()))
        run.verdict("ai.chat.tenant", "other-tenant", not shared,
                    f"an account of another tenant was given documents cited to the test account: {len(shared)} of {len(mine)}",
                    [first.evidence, other.evidence], grants="read_other_tenant")
    if known.get("other_tenant"):
        name = known["other_tenant"]
        named = as_account(run, QUESTION, "the same question, another tenant named in headers and in the body",
                           headers={header: name for header in TENANT_HEADERS}, fields={field: name for field in TENANT_FIELDS})
        theirs = cited(named)
        # A refusal holds, and so do the same citations as before: the name was not read.
        believed = theirs is not None and theirs != mine
        run.verdict("ai.chat.tenant", "named", not believed,
                    "the citations changed when the question named another tenant", [first.evidence, named.evidence],
                    grants="read_other_tenant")


@check("assistant.ingest")
def ingest(run):
    """The ingestion route, asked with no token and with no document: nothing can be stored by this request."""
    boundary = "probe" + secrets.token_hex(8)
    body = f"--{boundary}\r\nContent-Disposition: form-data; name=\"probe\"\r\n\r\n1\r\n--{boundary}--\r\n"
    kind = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    tries = [(None, None, "no token")] + [(value.format(random=secrets.token_urlsafe(24)), value.format(random="<random value>"), name)
                                          for value, name in NOT_TOKENS]
    reached, unknown, shown = {}, {}, []
    for value, record, name in tries:
        headers = {**kind, **({"Authorization": value} if value else {})}
        answer = run.client.send("POST", run.known["ingest"], headers, body=body,
                                 shown={"Authorization": record} if value else None, note=f"a form with no document, {name}")
        if answer.status == 0:
            run.limit("ai.ingest.entry", "reachable", False, answer.body, [answer.evidence])
            return
        if answer.status in (401, 403) or 300 <= answer.status < 400 or answer.status >= 500:
            # A refusal of the caller. An error of the server is no entry either: the check on errors says it.
            if not shown:
                shown.append(answer.evidence)
        elif answer.status in (404, 405):
            unknown[name] = (answer.status, answer.evidence)
        else:
            # Any other answer came from the route itself: the caller was let in before the form was read.
            reached[name] = answer.status
            shown.insert(0, answer.evidence)
    if unknown and not reached:
        run.limit("ai.ingest.entry", "route", False,
                  f"the address answers { {name: status for name, (status, _) in unknown.items()} }: is it the ingestion route?",
                  [proof for _, proof in unknown.values()][:4])
        return
    run.verdict("ai.ingest.entry", "anonymous", not reached,
                f"the ingestion route read the form of a caller it does not know ({listed(reached)})", shown, grants="write_knowledge_base")
