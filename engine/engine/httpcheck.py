"""A check described as data: one read-only request, and rules about its answer.

    {"id": "server.methods", "group": "srv.methods", "needs": ["base"], "kind": "http",
     "request": {"method": "TRACE", "at": "base", "note": "a TRACE request"},
     "rules": [{"key": "trace", "statusNot": "2xx"}]}

request   method, the known address it goes to (at), an optional path, a note for the record.
          headers: fixed headers sent with it, never a credential.
          paths: several paths, one request each, whatever the target is made of.
          pathsBy: paths by technology, one request each, for the technologies of the target.
          A path of paths or pathsBy is a text, or {"path": "/x", "has": "word", "not": "word"}: the
          answer then counts only when its body holds the first word and not the second. A page that
          answers 200 to everything does not count.
          A path the target declares as a decoy (decoyPaths) is not read: a decoy answers on purpose.
rules     each writes one verdict (key) or one observation (limit) of the group. A rule holds when:
            header       the header is there (and holds `contains`, when given)
                         with `lacks`: the header is absent, or does not hold the word
            any          one of several header conditions holds
            statusIs     the status is in the class ("2xx") or is the number ("405"). "0": no answer at all
            statusNot    the status is not
            bodyLacks    the body of the answer does not hold the word
            noKey        the answer is not a JSON object that lists one of these keys under the key `under`.
                         It reads an index, so that an endpoint is known without being called: what is
                         listed there is named in the verdict.
            noAnswer     none of the paths or pathsBy requests got a status of the class
                         with `secret`: a file that answered is screened for secrets of a known shape
                         (secrets.json). When it holds one, the rule fails with that code instead, and
                         names the kinds of secret, never a value.
          when: "https" or "http" keeps a rule for one transport. grants: what failing it gives.
          held, failed: a code of the closed list of observations (observed.json). Its values come from
          the condition: header and value, status and method, or the paths that answered.
unreachable  the observation written, alone, when the target did not answer.

Only the methods below are allowed: a check written as data reads, it never changes the target."""
import json
import secrets

from . import secrets as screen
from .core import OBSERVED, OutOfScope, PackError, exchange, label, lines, replayable, seen

METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
REQUEST_KEYS = {"method", "at", "path", "note", "paths", "pathsBy", "headers"}
RULE_KEYS = {"key", "limit", "when", "header", "contains", "lacks", "any", "statusIs", "statusNot", "bodyLacks", "noAnswer",
             "noKey", "under", "grants", "held", "failed", "secret"}
# A check written as data carries no credential: it sees what anybody sees.
NO_HEADER = ("authorization", "proxy-authorization", "cookie")
CONDITIONS = ("header", "any", "statusIs", "statusNot", "bodyLacks", "noAnswer", "noKey")


def in_class(status, spec):
    """Whether a status is in "2xx", or is "405"."""
    spec = str(spec)
    return status // 100 == int(spec[0]) if spec.endswith("xx") else status == int(spec)


def listed(body, under, keys):
    """The keys of the list that a JSON answer holds in its object `under`, in the order of the list."""
    try:
        index = json.loads(body)
    except ValueError:
        return []
    inside = index.get(under) if isinstance(index, dict) else None
    return [key for key in keys if key in inside] if isinstance(inside, dict) else []


def valid_class(spec):
    spec = str(spec)
    return (len(spec) == 3 and spec[0] in "12345" and spec.endswith("xx")) or (spec.isdigit() and 100 <= int(spec) <= 599) \
        or spec == "0"


def spot(value):
    """A path, the word its answer must hold to count and the word it must not, from a text or an object."""
    return (value, "", "") if isinstance(value, str) else (value.get("path"), value.get("has", ""), value.get("not", ""))


def valid_spot(value):
    if isinstance(value, dict) and set(value) - {"path", "has", "not"}:
        return False
    path, has, lacks = spot(value) if isinstance(value, (str, dict)) else (None, "", "")
    return isinstance(path, str) and path.startswith("/") and isinstance(has, str) and isinstance(lacks, str)


def counts(body, words):
    """Whether an answer is the thing looked for: it holds the expected word and not the excluded one."""
    has, lacks = words
    body = body.lower()
    return has.lower() in body and not (lacks and lacks.lower() in body)


def validate(entry, group_keys, technologies, where):
    """Refuses a description the runner could not play as written. group_keys: the check texts of its group."""
    request = entry.get("request")
    if not isinstance(request, dict) or set(request) - REQUEST_KEYS:
        raise PackError(f"{where}: request must hold only {sorted(REQUEST_KEYS)}")
    if request.get("method") not in METHODS:
        raise PackError(f"{where}: method must be one of {METHODS}")
    if request.get("at") not in entry.get("needs", ()):
        raise PackError(f"{where}: request.at must be one of the needs of the check")
    paths_by = request.get("pathsBy", {})
    if set(paths_by) - technologies:
        raise PackError(f"{where}: pathsBy names an unknown technology")
    several = bool(paths_by) or "paths" in request
    if several and "path" in request:
        raise PackError(f"{where}: one path, or several with paths and pathsBy, not both")
    for paths in [*paths_by.values(), request.get("paths", []), [request.get("path", "/")]]:
        if not isinstance(paths, list) or not all(valid_spot(p) for p in paths):
            raise PackError(f"{where}: a path starts with /, alone or as {{path, has, not}}")
    sent = request.get("headers", {})
    if not isinstance(sent, dict) or not all(isinstance(k, str) and k == k.lower() and isinstance(v, str) for k, v in sent.items()):
        raise PackError(f"{where}: headers are named in lower case and hold a text")
    if set(sent) & set(NO_HEADER):
        raise PackError(f"{where}: a check written as data sends no credential")
    rules = entry.get("rules")
    if not isinstance(rules, list) or not rules:
        raise PackError(f"{where}: at least one rule")
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) - RULE_KEYS:
            raise PackError(f"{where}: a rule must hold only {sorted(RULE_KEYS)}")
        name = rule.get("key") or rule.get("limit")
        if ("key" in rule) == ("limit" in rule) or name not in group_keys:
            raise PackError(f"{where}: a rule names one key or one limit that has its text in the group")
        if rule.get("when") not in (None, "https", "http"):
            raise PackError(f"{where}.{name}: when is https or http")
        given = [c for c in CONDITIONS if c in rule]
        if len(given) > 1 or (not given and "key" in rule):
            raise PackError(f"{where}.{name}: one condition among {CONDITIONS}")
        for spec in (rule.get(c) for c in ("statusIs", "statusNot", "noAnswer")):
            if spec is not None and not valid_class(spec):
                raise PackError(f"{where}.{name}: a status is a class (2xx) or a number")
        for code in (rule[k] for k in ("held", "failed", "secret") if k in rule):
            if code not in OBSERVED["observations"]:
                raise PackError(f"{where}.{name}: held, failed and secret name a code of the closed list of observations")
        if "secret" in rule and "noAnswer" not in rule:
            raise PackError(f"{where}.{name}: secret goes with noAnswer: it screens the files that answered")
        if "bodyLacks" in rule and not (isinstance(rule["bodyLacks"], str) and rule["bodyLacks"]):
            raise PackError(f"{where}.{name}: bodyLacks names a word")
        if ("noKey" in rule) != ("under" in rule):
            raise PackError(f"{where}.{name}: noKey goes with under, the key of the object it reads")
        if "noKey" in rule and not (isinstance(rule["under"], str) and rule["under"] and isinstance(rule["noKey"], list) and rule["noKey"]
                                    and all(isinstance(key, str) and key for key in rule["noKey"])):
            raise PackError(f"{where}.{name}: noKey lists keys, under names one")
        if several != ("noAnswer" in rule) and ("key" in rule or "noAnswer" in rule):
            raise PackError(f"{where}.{name}: noAnswer goes with paths or pathsBy, and nothing else does")
        if "contains" in rule and "lacks" in rule:
            raise PackError(f"{where}.{name}: contains or lacks, not both")
        for condition in [rule] if "header" in rule else rule.get("any", []):
            if not isinstance(condition, dict) or not isinstance(condition.get("header"), str) \
                    or condition["header"] != condition["header"].lower():
                raise PackError(f"{where}.{name}: a header is named in lower case")
    if "unreachable" in entry and entry["unreachable"] not in group_keys:
        raise PackError(f"{where}: unreachable names a text of the group")


def join(base, path):
    return base.rstrip("/") + "/" + path.lstrip("/") if path else base


def header_holds(headers, condition):
    value = headers.get(condition["header"], "")
    if "lacks" in condition:
        return condition["lacks"].lower() not in value.lower()
    return bool(value) and condition.get("contains", "").lower() in value.lower()


def runner(entry):
    """The function the engine plays for one described check."""
    request, group = entry["request"], entry["group"]

    def play(run):
        base = run.known[request["at"]]
        secure = base.lower().startswith("https")
        paths_by, sent, note = request.get("pathsBy", {}), request.get("headers") or None, request.get("note", "")
        words_of = {}
        if paths_by or "paths" in request:
            # A check played on request, out of its context, tries every technology it knows.
            techs = sorted(set(paths_by) & run.stack()) or (sorted(paths_by) if entry["id"] in run.forced else [])
            answers = []
            # A decoy answers on purpose and tells its owner who opened it: it is neither opened nor judged.
            decoys = {join(base, path) for path in lines(run.target.get("decoyPaths"))}
            for path, has, lacks in map(spot, [*request.get("paths", []), *(p for tech in techs for p in paths_by[tech])]):
                if path in words_of or join(base, path) in decoys:
                    continue                    # two technologies may name the same path: it is read once
                try:
                    answers.append((path, run.client.send(request["method"], join(base, path), sent, note=note)))
                    words_of[path] = (has, lacks)
                except OutOfScope:
                    continue
            answer = None
            if not answers:
                return                          # no path for what this target is made of: nothing was read, nothing is said
            if all(a.status == 0 for _, a in answers) and "unreachable" in entry:
                run.limit(group, entry["unreachable"], False, seen("UNREACHABLE", error=answers[0][1].body), [answers[0][1].evidence])
                return
        else:
            answer = run.client.send(request["method"], join(base, request.get("path", "")), sent, note=note)
            answers = [("", answer)]
            if answer.status == 0 and "unreachable" in entry:
                run.limit(group, entry["unreachable"], False, seen("UNREACHABLE", error=answer.body), [answer.evidence])
                return
        absent = None                           # the answer to an address that does not exist, asked when needed
        for rule in entry["rules"]:
            if rule.get("when") and (rule["when"] == "https") != secure:
                continue
            shown = [a.evidence for _, a in answers][:4]
            values, kinds = {}, []
            if "header" in rule:
                ok = header_holds(answer.headers, rule)
                values = {"header": rule["header"], "value": answer.headers.get(rule["header"]) or "absent"}
                default = "HEADER_SEEN"
            elif "any" in rule:
                ok = any(header_holds(answer.headers, condition) for condition in rule["any"])
                default = ""
            elif "statusIs" in rule or "statusNot" in rule:
                # A 2xx that holds a refusal the target declares is a refusal, whatever its status says.
                inside = in_class(403 if run.declined(answer) else answer.status, rule.get("statusIs", rule.get("statusNot")))
                ok = inside if "statusIs" in rule else not inside
                values = {"status": answer.status, "method": request["method"]}
                default = "STATUS_RECEIVED"
            elif "bodyLacks" in rule:
                ok = rule["bodyLacks"].lower() not in answer.body.lower()
                default = "WORD_FOUND"
            elif "noKey" in rule:
                # A refusal reads as nothing listed, whatever its status says.
                found = [] if not in_class(answer.status, "2xx") or run.declined(answer) \
                    else listed(answer.body, rule["under"], rule["noKey"])
                ok = not found
                values = {"listed": found} if found else {}
                default = "KEYS_LISTED"
            elif "noAnswer" in rule:
                answered = {path: a.status for path, a in answers if in_class(a.status, rule["noAnswer"])
                            and counts(a.body, words_of.get(path, ("", "")))}
                # A path with no word to look for proves nothing on a server that answers any address. One
                # address that does not exist is asked, once, when such a path answered.
                wordless = [path for path in answered if not words_of[path][0]]
                if wordless and absent is None:
                    try:
                        absent = run.client.send(request["method"], join(base, "/" + secrets.token_hex(8)), sent,
                                                 note="an address that does not exist (control)")
                    except OutOfScope:
                        absent = False
                if wordless and absent and in_class(absent.status, rule["noAnswer"]):
                    run.limit(group, rule.get("key") or rule["limit"], False, seen("CATCH_ALL_SERVER", status=absent.status), [absent.evidence])
                    answered = {path: status for path, status in answered.items() if path not in wordless}
                    if not answered:
                        continue                # nothing left to judge: the limit says why
                ok = not answered
                # What answered, or what was read when nothing did: a held verdict shows what it rests on.
                shown = [a.evidence for path, a in answers if path in answered][:4] or [a.evidence for _, a in answers][:4]
                hits = [a for path, a in answers if path in answered][:4]
                values = {"paths": answered} if answered else {}
                default = "PATHS_ANSWER"
                if answered and "secret" in rule:
                    # What a served file holds, by kind. The value is read here and kept nowhere.
                    held = {kind for path, a in answers if path in answered for kind in screen.kinds_in(a.body)}
                    kinds = [kind for kind in screen.KINDS if kind in held]
            else:
                ok, default = False, ""          # an observation with no condition: said whenever its transport matches
            code = rule.get("held" if ok else "failed") or default
            if kinds:
                code = rule["secret"]
                values["secrets"] = [label("SECRET_" + kind.upper().replace("-", "_")) for kind in kinds]
            if not ok and replayable(code):
                # What was read, so it can be read again: each answer that made the rule fail.
                values["attack"] = [exchange(a) for a in hits] if "noAnswer" in rule else exchange(answer)
            detail = seen(code, **values) if code else ""
            if "limit" in rule:
                run.limit(group, rule["limit"], ok, detail, shown)
            else:
                run.verdict(group, rule["key"], ok, detail, shown, grants=rule.get("grants"))
    return play
