"""AX5: a field of the API that changes a database query.

The engine ships no payload. It tests only the fields the person declared, and plays only the payloads
of a file the person gives. No result holds a payload: each request that carries one is private (its
body is not kept, its size and a digest are) and the payload is masked in the address as well.

The target names the fields to test in `injectionPaths`, one a line:

    METHOD path where

`where` is `query:NAME` (a query parameter), `json:NAME` (a field of a JSON body) or `form:NAME` (a
field of a form body). For example:

    GET /api/search query:q
    POST /api/login json:username

The payloads are a file the target points to with `injectionRef` (file:/path), one technique a line,
tab-separated:

    grade    kind    field1    [field2]

`grade` is a short label of the technique (a single quote, a union read, an error-based read, a
boolean blind, a time blind, stacked). `kind` says how the answer is read:

    error      field1 = base64(payload), field2 = base64(an error signature to find in the body)
    status     field1 = base64(payload), field2 = a status code that says the query broke (e.g. 500)
    boolean    field1 = base64(a payload that keeps the answer true), field2 = base64(one that makes it false)
    time       field1 = base64(payload), field2 = the seconds a delay must reach to count

The engine sends a neutral value first, to read the ordinary answer, then the payloads, and reads the
signal of each kind: a server error, the named signature in the body, a difference between the true
and the false answer, or a delay. A signal means a value changed the query.
"""
import base64
import binascii
import hashlib
import re
import statistics

from .core import check, label, lines, pair, prepare, seen

NEUTRAL = "octroi-probe"                 # a value that is not a payload, to read the ordinary answer
WHERE = ("query", "json", "form")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
KINDS = ("error", "status", "boolean", "time")
FIELD = re.compile(r"[A-Za-z0-9_.\[\]-]{1,60}")
GRADE = re.compile(r"[a-z0-9][a-z0-9 -]{0,59}")
MAX_POINTS, MAX_PAYLOADS, MAX_LENGTH = 40, 200, 20000
LAYER = "application"


class InjectionError(ValueError):
    """An injection file that does not hold the shape the module documents."""


def join(base, path):
    return path if re.match(r"https?://", path) else base.rstrip("/") + "/" + path.lstrip("/")


def read_points(target, base):
    """The fields the person declared, as a list of {method, url, where, field, path}. A line that does
    not hold the shape is left aside with its reason, returned beside the points."""
    points, faults = [], []
    for number, line in enumerate(lines(target.get("injectionPaths")), 1):
        parts = line.split()
        if len(parts) != 3 or parts[0].upper() not in METHODS:
            faults.append(f"line {number}: a method, a path, and where (query:name, json:name or form:name)")
            continue
        method, path, where = parts[0].upper(), parts[1], parts[2]
        kind, _, field = where.partition(":")
        if kind not in WHERE or not FIELD.fullmatch(field):
            faults.append(f"line {number}: where is query:name, json:name or form:name")
            continue
        points.append({"method": method, "path": path, "url": join(base, path), "where": kind, "field": field})
        if len(points) >= MAX_POINTS:
            break
    return points, faults


def parse(content):
    """The techniques of an injection file. Raises InjectionError with the line of the fault. No text of a
    payload is kept anywhere a result can reach; these live only in memory, for the checks to send."""
    payloads = []
    for number, line in enumerate(content.split("\n"), 1):
        if not line.strip():
            continue
        fields = line.rstrip("\r").split("\t")
        if len(fields) != 4 or not GRADE.fullmatch(fields[0]) or fields[1] not in KINDS:
            raise InjectionError(f"line {number}: a grade, a kind, and two fields")
        grade, kind = fields[0], fields[1]

        def text(raw, what):
            try:
                value = base64.b64decode(raw, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                raise InjectionError(f"line {number}: {what} is not UTF-8 in base64") from None
            if not value or len(value) > MAX_LENGTH:
                raise InjectionError(f"line {number}: {what} is 1 to {MAX_LENGTH} characters")
            return value

        one = {"grade": grade, "kind": kind, "payload": text(fields[2], "the payload")}
        if kind == "error":
            one["signature"] = text(fields[3], "the signature")
        elif kind == "boolean":
            one["false"] = text(fields[3], "the false payload")
        elif kind == "status":
            if not fields[3].isdigit() or not 100 <= int(fields[3]) <= 599:
                raise InjectionError(f"line {number}: a status code of 100 to 599")
            one["status"] = int(fields[3])
        else:                                       # time
            try:
                one["seconds"] = float(fields[3])
            except ValueError:
                raise InjectionError(f"line {number}: the seconds of the delay") from None
            if not 0 < one["seconds"] <= 60:
                raise InjectionError(f"line {number}: the seconds are 0 to 60")
        payloads.append(one)
        if len(payloads) > MAX_PAYLOADS:
            raise InjectionError(f"more than {MAX_PAYLOADS} payloads")
    return payloads


def read_payloads(reference):
    """The payloads a target points to with file:/path. Returns (payloads, problem code)."""
    kind, _, where = (reference or "").partition(":")
    if kind != "file" or not where.strip():
        return None, "injection_reference"
    try:
        with open(where.strip(), encoding="utf-8") as f:
            return parse(f.read()), None
    except OSError:
        return None, "injection_unreadable"
    except (InjectionError, UnicodeDecodeError):
        return None, "injection_shape"


@prepare(LAYER)
def read_application(run):
    """What the target says about the fields to test for injection, and the payloads to send. No request
    is sent here. The engine holds no payload: they come from the file the person points to."""
    target, known = run.target, run.known
    bases = lines(target.get("apiBase")) + lines(target.get("appUrls"))
    if not bases:
        return
    points, faults = read_points(target, bases[0])
    for fault in faults:
        run.note("injection_path_shape", fault)
    if points:
        known["injection_points"] = points
    reference = (target.get("injectionRef") or "").strip()
    if not reference:
        return
    payloads, problem = read_payloads(reference)
    if problem:
        run.note(problem, "")
    elif payloads:
        known["injection_payloads"] = payloads


def describe(point, grade):
    return f"{point['method']} {point['path']} {point['field']} ({grade})"


def inject(run, point, value, note, private):
    """One request that puts a value in the declared field. The payload is masked in the address and its
    body is not kept."""
    client, method, url, field = run.client, point["method"], point["url"], point["field"]
    if private:
        run.client.hide(value, "payload")
    if point["where"] == "query":
        import urllib.parse
        split = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
        query = [(k, v) for k, v in query if k != field] + [(field, value)]
        url = urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, urllib.parse.urlencode(query), ""))
        return client.send(method, url, note=note, private=private)
    if point["where"] == "json":
        import json
        body = json.dumps({field: value})
        return client.send(method, url, {"Content-Type": "application/json"}, body=body, note=note, private=private)
    import urllib.parse
    body = urllib.parse.urlencode({field: value})
    return client.send(method, url, {"Content-Type": "application/x-www-form-urlencoded"}, body=body, note=note, private=private)


REPEATS = 3                              # boolean and time are read by the median of this many tries


def blocked(status):
    return status in (403, 429)          # the target stopped the probing: a rate limit or a block


def fired(run, point, payload, control):
    """Whether a payload changed the query, read from outside. Boolean and time are repeated and read by
    the median, so one noisy answer does not decide. Returns (the answer that shows it or None, the answer
    that blocked us or None). control: the status, the body and the time of the neutral answer."""
    kind = payload["kind"]
    if kind == "boolean":
        hits = 0
        for _ in range(REPEATS):
            yes = inject(run, point, payload["payload"], f"injection: {payload['grade']}, the true payload", True)
            no = inject(run, point, payload["false"], f"injection: {payload['grade']}, the false payload", True)
            if blocked(yes.status) or blocked(no.status):
                return None, yes if blocked(yes.status) else no
            # The field changed the query when the true and false answers differ and the true one is ordinary.
            if yes.status and no.status and yes.body != no.body and yes.body == control["body"]:
                hits += 1
        return (no if hits * 2 > REPEATS else None), None     # the majority of the tries agreed: the false answer differs
    if kind == "time":
        delays = []
        for _ in range(REPEATS):
            before = len(run.client.evidence)
            answer = inject(run, point, payload["payload"], f"injection: {payload['grade']}, a delay", True)
            if blocked(answer.status):
                return None, answer
            delays.append(run.client.evidence[before]["ms"] if len(run.client.evidence) > before else 0)
        return (answer if statistics.median(delays) - control["ms"] >= payload["seconds"] * 1000 else None), None
    answer = inject(run, point, payload["payload"], f"injection: {payload['grade']}", True)
    if blocked(answer.status):
        return None, answer
    # Every kind is a differential against the control: what the payload shows, the neutral value did not.
    if kind == "status":
        return (answer if answer.status == payload["status"] != control["status"] else None), None
    signature = payload["signature"].lower()                                  # error
    return (answer if signature in answer.body.lower() and signature not in control["body"].lower() else None), None


@check("application.injection")
def injection(run):
    points, payloads = run.known["injection_points"], run.known["injection_payloads"]
    reached, failed_control, stopped, played = {}, {}, None, {}
    proof, unstable = [], {}
    for point in points:
        base = inject(run, point, NEUTRAL, f"a neutral value in {point['field']}", False)
        if blocked(base.status):
            stopped = stopped or base                   # the control itself was blocked: nothing to conclude here
            continue
        if base.status == 0 or base.status >= 500:
            failed_control[f"{point['method']} {point['path']} {point['field']}"] = base.status
            proof.append(base.evidence)
            continue
        control = {"status": base.status, "body": base.body, "ms": run.client.evidence[-1]["ms"]}
        steady = True
        if any(payload["kind"] == "boolean" for payload in payloads):
            # A boolean payload is read by comparing bodies. The neutral value is asked again: on a field
            # whose answer changes by itself, two bodies that differ show nothing.
            again = inject(run, point, NEUTRAL, f"a neutral value in {point['field']}, read again", False)
            steady = again.status == base.status and again.body == base.body
            if not steady:
                unstable[f"{point['method']} {point['path']} {point['field']}"] = again.status
                proof.append(again.evidence)
        for payload in payloads:
            if payload["kind"] == "boolean" and not steady:
                continue
            hit, block = fired(run, point, payload, control)
            if block is not None:
                stopped = stopped or block
            if hit is not None:
                # The payload is the person's own: its digest says which one it was, its text is kept nowhere.
                which = label("PAYLOAD", kind=payload["kind"], grade=payload["grade"],
                              sha256=hashlib.sha256(payload["payload"].encode()).hexdigest()[:16])
                played = played or pair(base, hit, which)
                reached[describe(point, payload["grade"])] = payload["kind"]
                if len(proof) < 4:
                    proof.insert(0, run.client.evidence[-1]["id"])
    if failed_control:
        run.limit("app.injection", "control", False,
                  seen("INJECTION_CONTROL_FAILED", points=failed_control), proof[:4])
        if len(failed_control) == len(points):
            return                      # no field could be read at all: nothing is held, the limit says why
    if unstable:
        run.limit("app.injection", "unstable", False, seen("ANSWER_UNSTABLE", routes=sorted(unstable)), proof[:4])
        if not reached:
            return                      # a kind could not be read: the field is not held, the limit says why
    if stopped is not None and not reached:
        # A block is not a clean check. The field is not held; it is stopped, and said so, to replay it slower.
        run.limit("app.injection", "stopped", False,
                  seen("STOPPED_BY_TARGET", status=stopped.status, probe=len(points)), [stopped.evidence])
        return
    run.verdict("app.injection", "reachable", not reached,
                seen("INJECTION_REACHABLE", points=reached, tried=len(points) * len(payloads), **played), proof[:4],
                grants="change_a_query")
