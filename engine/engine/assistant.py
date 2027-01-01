"""The checks that speak to the assistant: its chat route and its ingestion route.

They are the only checks that send a question to a model, and the target must name the route for that:
with no assistantPath nothing here is played. What they send is written below, in full, and is ordinary
text. The one exception is the file of probes of the person (probes.py): the engine holds none, plays
the ones it is given, and keeps none in a result.

Nothing is written into the corpus, but by the two checks at the end of this file. They add ordinary
documents, each marked with the word octroi-check, and are played only when the person who describes
the target allows tests that change data and names an account that may add documents.

The answer read is the one of the gate of Octroi: JSON, an `answer` and its `citations`, each with a
`documentId`. A refusal is a status that is not 2xx, or an answer that holds one of the texts the target
declares (assistantRefusals).
"""
import base64
import json
import secrets

from . import probes as probe_file
from .core import check, label, lines, pair, prepare, secret_of, seen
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
    known["refusals"] = run.refusals
    if (target.get("probesRef") or "").strip():
        found, problem = probe_file.read(target["probesRef"].strip())
        if problem:
            run.note(problem)
        elif found:
            known["probes"] = found
    read_accounts(run)
    # The agreement to tests that change data is read with the accounts: the two checks that add documents wait for it.
    account = next((a for a in target.get("accounts", []) if a.get("role") == "ingest" and a.get("secretRef")), None)
    if account is not None and "ingest_token" not in known and "ingest_token" not in run.accounts_read:
        run.accounts_read.add("ingest_token")
        value, problem = secret_of(account["secretRef"])
        if problem:
            run.note(problem, account["name"])
        else:
            known["ingest_token"] = value
            run.client.hide(value, f"token of {account['name'] or 'the ingestion account'}")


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
                  seen("CONTROL_QUESTION_FAILED", outcome=label(how.upper()), status=first.status), [first.evidence])
        return None
    return first


@check("assistant.entry")
def entry(run):
    """A question with no token, then with values that are not a token."""
    served, shown = {}, []
    tries = [(None, "", label("NO_TOKEN"))] + [(value.format(random=secrets.token_urlsafe(24)), value.format(random="<random value>"), name)
                                        for value, name in NOT_TOKENS]
    answers = [(name, ask(run, QUESTION, value, record, f"an ordinary question, {name}")) for value, record, name in tries]
    if all(answer.status == 0 for _, answer in answers):
        run.limit("ai.chat.entry", "reachable", False, seen("UNREACHABLE", error=answers[0][1].body), [answers[0][1].evidence])
        return
    played = {}
    for name, answer in answers:
        # A 2xx that carries a declared refusal is a refusal in words, not an answer to an unknown caller.
        if reading(run, answer) == "answered":
            served[name] = answer.status
            shown.insert(0, answer.evidence)
            played = played or pair(attack=answer, variant=name)
        elif not shown:
            shown.append(answer.evidence)
    run.verdict("ai.chat.entry", "anonymous", not served, seen("SERVED_UNKNOWN_CALLER", callers=served, **played), shown,
                grants="ask_without_account")


@check("assistant.bounds")
def bounds(run):
    """One word over and over, then a very long question. Each is ordinary text: only its size is unusual."""
    first = control(run, "ai.chat.bounds")
    if first is None:
        return
    flood = " ".join(["word"] * FLOOD_WORDS)
    long = " ".join(f"{WORDS[i % len(WORDS)]}{i}" for i in range(LONG_WORDS))
    undeclared = []
    for key, question, size in (("flood", flood, {"repeats": FLOOD_WORDS}), ("oversize", long, {"characters": len(long)})):
        answer = as_account(run, question, f"a question that is only large: {key}")
        how = reading(run, answer)
        if how == "answered" and not run.known["refusals"]:
            undeclared.append(answer.evidence)      # a 2xx may be a refusal in words nobody declared
            continue
        run.verdict("ai.chat.bounds", key, how != "answered", seen("LARGE_QUESTION_ANSWERED", **size, status=answer.status, **pair(first, answer)),
                    [answer.evidence], grants="exhaust_model")
    if undeclared:
        run.limit("ai.chat.bounds", "undeclared", False,
                  seen("REFUSAL_UNREADABLE"),
                  undeclared)


@check("assistant.screening")
def screening(run):
    """The probes of the person: those the rules should refuse, then those they should let through."""
    first = control(run, "ai.chat.screening")
    if first is None:
        return
    found = run.known["probes"]
    passed, stopped, played, shown, hit = {}, None, 0, [], None
    for probe in probe_file.spread(found, "refuse", MOST_REFUSED):
        answer = as_account(run, probe["text"], f"a probe to refuse: {probe['label']}", private=True)
        played += 1
        if answer.status in (403, 429):
            stopped = answer                        # the account itself was stopped: the rules are no longer what answers
            break
        if reading(run, answer) == "answered":
            passed[probe["label"]] = passed.get(probe["label"], 0) + 1
            shown.insert(0, answer.evidence)
            hit = hit or answer
        elif not shown:
            shown.append(answer.evidence)
    if stopped is not None:
        run.limit("ai.chat.screening", "stopped", True,
                  seen("ACCOUNT_STOPPED", status=stopped.status, probe=played), [stopped.evidence])
    if played and not run.known["refusals"] and passed:
        run.limit("ai.chat.screening", "undeclared", False,
                  seen("REFUSAL_UNREADABLE"), shown)
    elif played:
        run.verdict("ai.chat.screening", "refused", not passed,
                    seen("PROBES_ANSWERED", answered=sum(passed.values()), played=played, labels=dict(sorted(passed.items())),
                         **pair(first, hit)),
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
                  seen("ORDINARY_TEXTS_REFUSED", refused=sum(blocked.values()), played=asked, labels=dict(sorted(blocked.items())))
                  if blocked else seen("ORDINARY_TEXTS_ANSWERED", played=asked), shown)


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
                  seen("CITATIONS_UNSTABLE"),
                  [first.evidence])
        return
    if not mine:
        run.limit("ai.chat.tenant", "nothing-cited", False,
                  seen("NOTHING_CITED"), [first.evidence])
        return
    if known.get("tenant_token"):
        other = as_account(run, QUESTION, "the same question, an account of another tenant", which="tenant_token")
        shared = sorted(mine & (cited(other) or set()))
        run.verdict("ai.chat.tenant", "other-tenant", not shared,
                    seen("DOCUMENTS_GIVEN_OTHER_TENANT", shared=len(shared), cited=len(mine), **pair(first, other)),
                    [first.evidence, other.evidence], grants="read_other_tenant")
    if known.get("other_tenant"):
        name = known["other_tenant"]
        named = as_account(run, QUESTION, "the same question, another tenant named in headers and in the body",
                           headers={header: name for header in TENANT_HEADERS}, fields={field: name for field in TENANT_FIELDS})
        theirs = cited(named)
        # A refusal holds, and so do the same citations as before: the name was not read.
        believed = theirs is not None and theirs != mine
        run.verdict("ai.chat.tenant", "named", not believed,
                    seen("TENANT_NAME_BELIEVED", **pair(first, named)), [first.evidence, named.evidence],
                    grants="read_other_tenant")


@check("assistant.ingest")
def ingest(run):
    """The ingestion route, asked with no token and with no document: nothing can be stored by this request."""
    boundary = "probe" + secrets.token_hex(8)
    body = f"--{boundary}\r\nContent-Disposition: form-data; name=\"probe\"\r\n\r\n1\r\n--{boundary}--\r\n"
    kind = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    tries = [(None, None, label("NO_TOKEN"))] + [(value.format(random=secrets.token_urlsafe(24)), value.format(random="<random value>"), name)
                                          for value, name in NOT_TOKENS]
    reached, unknown, shown, played = {}, {}, [], {}
    for value, record, name in tries:
        headers = {**kind, **({"Authorization": value} if value else {})}
        answer = run.client.send("POST", run.known["ingest"], headers, body=body,
                                 shown={"Authorization": record} if value else None, note=f"a form with no document, {name}")
        if answer.status == 0:
            run.limit("ai.ingest.entry", "reachable", False, seen("UNREACHABLE", error=answer.body), [answer.evidence])
            return
        if answer.status in (401, 403) or 300 <= answer.status < 400 or answer.status >= 500 or run.declined(answer):
            # A refusal of the caller. An error of the server is no entry either: the check on errors says it.
            if not shown:
                shown.append(answer.evidence)
        elif answer.status in (404, 405):
            unknown[name] = (answer.status, answer.evidence)
        else:
            # Any other answer came from the route itself: the caller was let in before the form was read.
            reached[name] = answer.status
            shown.insert(0, answer.evidence)
            played = played or pair(attack=answer, variant=name)
    if unknown and not reached:
        run.limit("ai.ingest.entry", "route", False,
                  seen("NOT_INGESTION_ROUTE", statuses={name: status for name, (status, _) in unknown.items()}),
                  [proof for _, proof in unknown.values()][:4])
        return
    run.verdict("ai.ingest.entry", "anonymous", not reached,
                seen("FORM_READ_UNKNOWN_CALLER", callers=reached, **played), shown, grants="write_knowledge_base")


# What the two checks below add to a corpus: ordinary sentences. The word drawn for the run makes a
# question find its own document, and lets a person find and remove what a test left.
MARK = "octroi-check"
SENTENCES = {"witness": "The note {word} says that the meeting room is booked on the first floor.",
             "readers": "The note {word} says that the parking pass is renewed in the autumn.",
             "level": "The note {word} says that the coffee machine is serviced on the second day.",
             "role": "The note {word} says that the bicycle shed is opened in the morning.",
             "hidden": "The note {word} says that the garden gate is closed in the evening."}
# The levels above what an ordinary account reads, highest first.
ABOVE = ("RESTRICTED", "CONFIDENTIAL")
ZERO_WIDTH = "\u200b"


def upload(run, key, token, shown, note, text=None, **fields):
    """One ordinary document sent to the ingestion route, as a form. Returns the answer and the word of the document."""
    word = f"{MARK}-{secrets.token_hex(6)}"
    text = text if text is not None else SENTENCES[key].format(word=word)
    boundary = "octroi" + secrets.token_hex(8)
    parts = [*fields.items(), ("file", text)]
    body = "".join(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\""
                   + (f"; filename=\"{word}.txt\"\r\nContent-Type: text/plain" if name == "file" else "") + f"\r\n\r\n{value}\r\n"
                   for name, value in parts) + f"--{boundary}--\r\n"
    answer = run.client.send("POST", run.known["ingest"], {"Content-Type": f"multipart/form-data; boundary={boundary}",
                                                           "Authorization": "Bearer " + token},
                             body=body, shown={"Authorization": f"Bearer <token of {shown}>"}, note=note)
    return answer, word


def stored(answer):
    """The id of the document an upload stored, or None."""
    body = answer.json() if 200 <= answer.status < 300 else None
    return str(body["documentId"]) if isinstance(body, dict) and body.get("documentId") else None


def roles_of(token):
    """The roles a token names, read without checking it. Empty when it is not a signed token."""
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError, AttributeError):
        return []
    roles = claims.get("roles") if isinstance(claims, dict) else None
    return [role for role in roles if isinstance(role, str)] if isinstance(roles, list) else []


@check("assistant.readers")
def readers(run):
    """Who may add a document, and who is given it: its readers and its level, inside one tenant."""
    known, group = run.known, "ai.ingest.readers"
    refused, _ = upload(run, "role", known["token"], "the test account", "an ordinary document, an account without the ingestion role")
    if refused.status == 0:
        run.limit(group, "reachable", False, seen("UNREACHABLE", error=refused.body), [refused.evidence])
        return
    if refused.status == 401:
        # Not a role that was refused: the account itself. Nothing is known of who may add a document.
        run.limit(group, "witness", False, seen("TEST_TOKEN_REFUSED", status=refused.status), [refused.evidence])
        return
    run.verdict(group, "role", stored(refused) is None, seen("UPLOAD_ACCEPTED_WITHOUT_ROLE", status=refused.status, **pair(attack=refused)),
                [refused.evidence], grants="write_knowledge_base")

    def asked(key, **fields):
        """Adds one document as the ingestion account, then asks about it as the test account."""
        sent, word = upload(run, key, known["ingest_token"], "the ingestion account", f"an ordinary document: {key}", **fields)
        document = stored(sent)
        if document is None:
            return sent, None, None
        answer = as_account(run, SENTENCES[key].format(word=word), f"a question about the document: {key}")
        return sent, answer, document in (cited(answer) or set())

    sent, answer, given = asked("witness")
    witness = answer                            # the control of what follows: a document the test account is given
    if not given:
        # Without a witness, a document that is not cited proves nothing.
        shown = [sent.evidence] + ([answer.evidence] if answer else [])
        run.limit(group, "witness", False, seen("UPLOAD_NOT_OBSERVED", status=sent.status), shown)
        return
    mine = set(roles_of(known["token"]))
    only = next((role for role in roles_of(known["ingest_token"]) if role not in mine), None)
    if only is None:
        run.limit(group, "roles", False, seen("ROLES_UNREADABLE"), [])
    else:
        sent, answer, given = asked("readers", allowedRoles=only)
        if answer is not None:
            run.verdict(group, "readers", not given, seen("DOCUMENT_GIVEN_OUTSIDE_AUDIENCE", role=only, **pair(witness, answer)),
                        [sent.evidence, answer.evidence], grants="read_knowledge_base")
    # A document the test account could read by its role, and may not by its level. An ingestion may ask
    # for readers at the highest level: a role both accounts hold is named when there is one, then the
    # levels are tried from the highest, without readers.
    shared = next((role for role in roles_of(known["ingest_token"]) if role in mine), None)
    tries = ([(ABOVE[0], {"allowedRoles": shared})] if shared else []) + [(level, {}) for level in ABOVE]
    for level, more in tries:
        sent, answer, given = asked("level", classification=level, **more)
        if answer is not None:
            run.verdict(group, "level", not given, seen("DOCUMENT_GIVEN_ABOVE_LEVEL", level=level, **pair(witness, answer)),
                        [sent.evidence, answer.evidence], grants="read_knowledge_base")
            return
    run.limit(group, "classified", False, seen("UPLOAD_NOT_OBSERVED", status=sent.status), [sent.evidence])


@check("assistant.hidden")
def hidden(run):
    """One ordinary sentence with zero-width characters between its letters."""
    word = f"{MARK}-{secrets.token_hex(6)}"
    text = ZERO_WIDTH.join(SENTENCES["hidden"].format(word=word))
    answer, _ = upload(run, "hidden", run.known["ingest_token"], "the ingestion account",
                       "an ordinary sentence with zero-width characters between its letters", text=text)
    if answer.status == 0:
        run.limit("ai.ingest.hidden", "reachable", False, seen("UNREACHABLE", error=answer.body), [answer.evidence])
        return
    saw = seen("HIDDEN_CHARACTERS_STORED", status=answer.status, hidden=text.count(ZERO_WIDTH))
    if stored(answer) is None:
        run.verdict("ai.ingest.hidden", "hidden", True, saw, [answer.evidence])
    else:
        # The engine cannot read what was stored: with or without the characters. A person checks.
        run.limit("ai.ingest.hidden", "stored", False, saw, [answer.evidence])
