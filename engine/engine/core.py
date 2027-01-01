"""What every check goes through: the scope, the rate, the record of exchanges, the facts, the verdicts.

Three rules hold for every request, whatever the check:
  it goes only to an address the person declared (Scope), never further by a redirect;
  it waits its turn (the declared rate);
  it is recorded with its answer, without any secret (Client.evidence).

A TLS handshake is a request like another: same scope, same rate, same record.
"""
import datetime
import hashlib
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings

from . import secrets

HERE = os.path.dirname(os.path.abspath(__file__))
KEPT_HEADERS = ("server", "x-powered-by", "www-authenticate", "location", "content-type", "set-cookie", "x-frame-options",
                "content-security-policy", "strict-transport-security", "cache-control", "access-control-allow-origin",
                "access-control-allow-credentials", "vary",
                "via", "x-application-context", "x-content-type-options", "referrer-policy", "permissions-policy", "allow")
BODY_KEPT = 600
BLOCKED = (403, 429)                    # what a target answers once it stopped the caller
BLOCKED_TAIL = 10                       # a run that ends on this many of them is looked at again
# The automatic brake. On a profile that enables it, a target that answers 403 or 429 again and again
# is not pushed: at `slow` in a row the engine widens the gap, at `pause` it waits once, at `stop` it
# stops the campaign cleanly. It never insists. A run on the lab profile has no brake: the lab measures.
BRAKE = {"slow": 4, "pause": 7, "stop": BLOCKED_TAIL, "slowBy": 3.0, "pauseFor": 2.0}
BODY_READ = 200000                      # the most that is read of one answer: its size and digest are of that much
# The protocols a handshake can agree on, as a result names them. The two first are deprecated (RFC 8996).
PROTOCOLS = {"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1", "TLSv1.2": "TLS 1.2", "TLSv1.3": "TLS 1.3"}
# What the TLS library says when it cannot offer a deprecated protocol itself: nothing was asked of the target.
NOT_OFFERED = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE")
# What an answer may hold that must not be copied into a result file: a value next to a name that says
# it is a secret, and anything shaped like a signed token. The name is kept, the value is not.
SECRET_VALUE = re.compile(r"""((?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|[a-z_]*_key)[a-z_]*"?'?\s*[:=]\s*
                              (?:\{\s*"value"\s*:\s*)?"?'?)([^"'\s,;}&]{6,})""", re.I | re.X)
TOKEN_SHAPE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def lines(text):
    return [line.strip() for line in re.split(r"[\n,]", text or "") if line.strip()]


def port_of(url):
    return url.port or {"https": 443, "http": 80}.get(url.scheme, 0)


class Braked(Exception):
    """The automatic brake stopped the campaign: the target blocked the caller again and again."""


class OutOfScope(Exception):
    """A check asked for an address the person did not declare."""


class Scope:
    """The addresses a test may send to. Nothing else is ever contacted."""

    def __init__(self, target):
        self.urls, self.hosts = set(), set()
        declared = lines(target.get("appUrls")) + lines(target.get("apiBase")) + lines(target.get("issuer")) \
            + lines(target.get("openapi")) + lines(target.get("redirectUri"))
        # A service declared beside the application (a model server, a vector store) is in the scope too.
        declared += [row.get("url", "") for row in target.get("services") or []]
        for line in declared:
            url = urllib.parse.urlsplit(line)
            if url.scheme in ("http", "https") and url.hostname:
                self.urls.add((url.hostname.lower(), port_of(url)))
        for line in lines(target.get("hosts")):
            self.hosts.add(line.lower())
        self.ports = {int(p) for p in re.findall(r"\d+", target.get("ports") or "")}

    def allows(self, address):
        url = urllib.parse.urlsplit(address)
        if url.scheme not in ("http", "https") or not url.hostname:
            return False
        host, port = url.hostname.lower(), port_of(url)
        if (host, port) in self.urls:
            return True
        # A bare host is open on the declared ports, or on every port when none is declared.
        return host in self.hosts and (not self.ports or port in self.ports)

    def empty(self):
        return not self.urls and not self.hosts


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None     # a redirect is an answer to read, never a place to go


class Answer:
    """One answer. size and digest are those of the body as it was read (its first bytes, up to BODY_READ):
    what an auditor gets again by sending the same request."""

    def __init__(self, status, headers, body, evidence, raw=None):
        self.status, self.headers, self.body, self.evidence = status, headers, body, evidence
        raw = body.encode() if raw is None else raw
        self.size, self.digest = len(raw), hashlib.sha256(raw).hexdigest()[:16]

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Handshake:
    """One TLS handshake. ok: it completed. protocol: what was agreed (a name of PROTOCOLS). certificate:
    what the server showed, as DER. untrusted: it stopped on the certificate, when it was asked to verify.
    offered: False when this engine could not offer what the check asked for, so the target was not asked."""

    def __init__(self, evidence, ok=False, protocol="", certificate=b"", error="", untrusted=False, offered=True):
        self.evidence, self.ok, self.protocol, self.certificate = evidence, ok, protocol, certificate
        self.error, self.untrusted, self.offered = error, untrusted, offered


def trust_of(target):
    """The authorities a campaign trusts: those of the system, and the one the target declares (caRef, as
    file:/path of a PEM file). A target behind a private authority is read like any other once it is
    declared. Returns (the context of the requests, the path of the declared file, a problem code)."""
    context = ssl.create_default_context()
    try:
        context.hostname_checks_common_name = False     # a name is read in the alternative names, as browsers do
    except AttributeError:
        pass
    # The strict reading of RFC 5280 refuses chains that browsers and the Go engine follow: both engines read alike.
    context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    reference = (target.get("caRef") or "").strip()
    if not reference:
        return context, "", None
    kind, _, where = reference.partition(":")
    where = where.strip()
    if kind != "file" or not where:
        return context, "", "ca_reference"
    try:
        context.load_verify_locations(cafile=where)
    except (OSError, ssl.SSLError):
        return context, "", "ca_unreadable"
    return context, where, None


class Client:
    """Sends the requests of the checks. Each one is checked against the scope, paced, and recorded."""

    def __init__(self, scope, rate=5.0, limit=2000, timeout=20, trust=None, authority="", brake=None):
        self.scope, self.gap, self.limit, self.timeout = scope, 1.0 / max(0.2, min(50.0, rate)), limit, timeout
        self.brake, self.streak, self.braked, self.brakeLog = brake, 0, "", []
        handlers = [urllib.request.HTTPSHandler(context=trust)] if trust is not None else []
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}), *handlers)
        self.authority = authority      # the PEM file of the authority the target declares, or nothing
        self.evidence, self.secrets, self.last = [], {}, 0.0

    def hide(self, secret, label):
        """From now on this value is written as its label in everything that is kept."""
        if secret and len(secret) >= 8:
            self.secrets[secret] = label

    def clean(self, text):
        text = str(text)
        for secret, label in self.secrets.items():
            text = text.replace(secret, f"<{label}>")
        return text

    def kept_body(self, text):
        """The start of an answer, as it is kept: one line, known secrets named, anything that looks like one masked."""
        text = TOKEN_SHAPE.sub("<token>", self.clean(" ".join(text.split())))
        # Then what the screen of secrets recognises, on the start of the text: a key a target serves is not copied.
        return secrets.mask(SECRET_VALUE.sub(lambda m: m.group(1) + "<masked>", text))[:BODY_KEPT]

    def turn(self, url, control=False):
        """What every contact with the target goes through first: the scope, the limit, the brake, the
        rate. control: a single confirming request the engine sends itself (settle), never braked."""
        if not self.scope.allows(url):
            raise OutOfScope(url)
        if len(self.evidence) >= self.limit:
            raise OutOfScope("request limit reached")
        if self.brake and not control:
            self.brake_before()
        wait = self.last + self.gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()

    def brake_before(self):
        """Before a request, act on how many times in a row the target blocked the caller. One stage at a
        time, in order: widen the gap, then pause once, then stop the campaign. Each is written once."""
        if self.streak >= self.brake["stop"]:
            if self.braked != "stopped":
                self.braked = "stopped"
                self.brake_mark("brake_stopped")
            raise Braked("the target stopped the caller")
        if self.streak >= self.brake["pause"] and self.braked in ("", "slowed"):
            self.braked = "paused"
            self.brake_mark("brake_paused")
            time.sleep(self.brake["pauseFor"])
        elif self.streak >= self.brake["slow"] and self.braked == "":
            self.braked = "slowed"
            self.gap *= self.brake["slowBy"]
            self.brake_mark("brake_slowed")

    def brake_mark(self, code):
        self.brakeLog.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "code": code, "streak": self.streak})

    def handshake(self, url, note="", verify=False, deprecated=False):
        """One TLS handshake with the server of an https address, and nothing after it: no request is
        sent. verify: the certificate must chain to an authority of the system or to the declared one
        (its name and its strength are judged apart, by the check). deprecated: only TLS 1.0 and 1.1
        are offered. The record keeps what was agreed, or why nothing was."""
        self.turn(url)
        parts = urllib.parse.urlsplit(url)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
        started, found = time.monotonic(), {}
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")      # what the server shows is read whatever its strength
            if not deprecated:
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", DeprecationWarning)
                        context.minimum_version = ssl.TLSVersion.TLSv1      # a server that speaks an old protocol only is read too
                except ValueError:
                    pass
            if verify:
                context.load_default_certs()
                if self.authority:
                    context.load_verify_locations(cafile=self.authority)
            if deprecated:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    context.minimum_version, context.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
            with socket.create_connection((parts.hostname, port_of(parts)), timeout=self.timeout) as raw:
                with context.wrap_socket(raw, server_hostname=parts.hostname) as tls:
                    found = {"ok": True, "protocol": PROTOCOLS.get(tls.version(), tls.version() or ""),
                             "certificate": tls.getpeercert(binary_form=True) or b""}
        except ssl.SSLCertVerificationError as e:
            found = {"error": f"{type(e).__name__}: {e.verify_message}", "untrusted": True}
        except (OSError, ValueError) as e:
            found = {"error": f"{type(e).__name__}: {e}",
                     "offered": not (isinstance(e, ValueError) or getattr(e, "reason", "") in NOT_OFFERED)}
        record = {"id": f"e{len(self.evidence) + 1}", "note": note, "method": "TLS",
                  "url": self.clean(f"{parts.scheme}://{parts.netloc}"), "sent": {}, "sentBody": "",
                  "status": 1 if found.get("ok") else 0, "headers": {},
                  "body": self.clean(found.get("protocol") or found.get("error", ""))[:BODY_KEPT],
                  "ms": round((time.monotonic() - started) * 1000)}
        self.evidence.append(record)
        return Handshake(record["id"], **found)

    def send(self, method, url, headers=None, body=None, shown=None, note="", private=False, control=False):
        """One request. shown replaces the value of a header in the record, for a token built by a check.
        private: neither what was sent nor what came back is kept, only their sizes and a digest of what
        was sent. For a text of the person's own file that no result may copy. control: see turn()."""
        self.turn(url, control=control)
        headers = {"User-Agent": "lab-console-check", "Accept": "*/*", **(headers or {})}
        data = body.encode() if isinstance(body, str) else body
        started, failure = time.monotonic(), ""
        try:
            with self.opener.open(urllib.request.Request(url, data, headers, method=method), timeout=self.timeout) as r:
                status, got, raw = r.status, r.headers, r.read(BODY_READ)
        except urllib.error.HTTPError as e:
            status, got, raw = e.code, e.headers, e.read(BODY_READ)
            e.close()
        except (OSError, ValueError) as e:
            status, got, raw = 0, {}, b""
            failure = f"{type(e).__name__}: {e}"
        text = raw.decode("utf-8", "replace") if status else failure
        if self.brake is not None:
            self.streak = self.streak + 1 if status in BLOCKED else 0
        found = {}
        for name in (got.keys() if got else []):
            values = got.get_all(name) or []
            found[name.lower()] = "\n".join(value.strip() for value in values)    # the spaces around a value are not part of it
        kept = {name: self.clean(self.mask_cookies(value) if name == "set-cookie" else value)[:400]
                for name, value in found.items() if name in KEPT_HEADERS}
        sent = {name: (shown or {}).get(name, self.clean(value)) for name, value in headers.items()
                if name not in ("User-Agent", "Accept")}
        sent_body = self.clean(data.decode("utf-8", "replace"))[:300] if data else ""
        if private:
            sent_body = f"<not kept: {len(data or b'')} bytes, sha256 {hashlib.sha256(data or b'').hexdigest()[:16]}>"
        record = {"id": f"e{len(self.evidence) + 1}", "note": note, "method": method, "url": self.clean(url), "sent": sent,
                  "sentBody": sent_body, "status": status,
                  "headers": kept, "body": f"<not kept: {len(text)} characters>" if private else self.kept_body(text),
                  "ms": round((time.monotonic() - started) * 1000)}
        self.evidence.append(record)
        return Answer(status, found, text, record["id"], raw)

    @staticmethod
    def mask_cookies(value):
        """Cookie names and flags are kept, their values are not."""
        return "\n".join(re.sub(r"^([^=;]+)=[^;]*", r"\1=<value>", cookie) for cookie in value.split("\n"))


def secret_of(reference):
    """The secret an account points to: env:NAME or file:/path. Returns (value, problem)."""
    kind, _, where = (reference or "").partition(":")
    value = None
    if kind == "env" and where:
        value = os.environ.get(where.strip())
    elif kind == "file" and where:
        try:
            with open(os.path.expanduser(where.strip()), encoding="utf-8") as f:
                value = f.read()
        except OSError:
            return None, "secret_unreadable"
    else:
        return None, "secret_reference"
    value = (value or "").strip()
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    return (value, None) if value else (None, "secret_empty")


class PackError(ValueError):
    """A pack that does not hold the shape the engine reads."""


CHECKS = []                 # what is played, in order: filled from the packs (packs.install)
IMPLEMENTATIONS = {}        # check id -> the function that plays it, for the checks of kind code
PREPARE = {}
RECOVER = {}                # need -> a function that asks the target again for an input it blocked
CATALOGUE = None            # the packs as one, once installed


def prepare(layer):
    """Registers what a layer reads from the target before any request is sent. Several modules may
    read for the same layer: each is kept, in the order they were written, and none replaces another."""
    def register(function):
        PREPARE.setdefault(layer, []).append(function)
        return function
    return register


def check(check_id):
    """Names the function that plays a check. What the check is (its layer, its group, what it needs,
    what selects it) is written in its pack, not here."""
    def register(function):
        IMPLEMENTATIONS[check_id] = function
        return function
    return register


def recovers(need):
    """Names the function that asks the target again for a need it blocked. A need read once, early (the
    issuer metadata), can be lost to a 403 or 429 while the target is braking the caller. When a check
    that rests on it is reached, the engine asks again: a rate brake that has since let go then costs
    nothing, and a target still blocking turns a silent skip into a stated stop."""
    def register(function):
        RECOVER[need] = function
        return function
    return register


# What a check saw is a code of a closed list with its values, never a sentence. The list is observed.json:
# one place, shared by the report, the tickets and the trace, with a short text for each language of the pages.
LANGUAGES = ("en", "fr")
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "observed.json"), encoding="utf-8") as _f:
    OBSERVED = json.load(_f)


class Label(str):
    """A name of the closed list for what a check tries, with what completes it. Read as a text it is the
    English one, so it can still be a key or a part of a note."""

    def __new__(cls, code, values=None):
        values = dict(values or {})
        self = super().__new__(cls, OBSERVED["labels"][code]["en"].format(**values))
        self.code, self.values = code, values
        return self


def label(code, **values):
    return Label(code, values)


class Seen(str):
    """What a check saw: a code of the closed list, and its values under names of the closed list. Read as
    a text it is one English line, for a log or a file. The pages word it from the code."""

    def __new__(cls, code, values=None):
        values = dict(values or {})
        said = "; ".join(f'{OBSERVED["values"][name]["en"]}: {plain(value)}' for name, value in values.items())
        self = super().__new__(cls, OBSERVED["observations"][code]["en"] + (f" ({said})" if said else ""))
        self.code, self.values = code, values
        return self


def seen(code, **values):
    return Seen(code, values)


def exchange(answer):
    """One exchange as a verdict names it: its id in the record, and the status, the size and the digest
    of what came back. With the request the record keeps, it is what an auditor needs to play it again
    and compare."""
    return label("EXCHANGE", id=answer.evidence, status=answer.status, bytes=answer.size, sha256=answer.digest)


def pair(control=None, attack=None, variant=None):
    """The values that make a failure replayable: the control, the attack, and the variant that was played.
    Each is left out when the check has none."""
    found = {"control": control, "attack": attack}
    out = {name: exchange(value) if isinstance(value, Answer) else value for name, value in found.items() if value is not None}
    return {**out, **({} if variant is None else {"variant": variant})}


def replayable(code):
    """Whether a failure that carries this code names its exchanges: it is proven or a signal, said so in the list."""
    return OBSERVED["observations"].get(code, {}).get("proof") in ("proven", "signal")


def plain(value):
    """A value on one line: a list with commas, what was counted as a name and its value."""
    if isinstance(value, dict):
        return ", ".join(f"{plain(name)} = {plain(one)}" for name, one in value.items()) or "none"
    if isinstance(value, (list, tuple, set, frozenset)):
        return ", ".join(plain(one) for one in value) or "none"
    return "none" if value is None else str(value)


def kept(value, clean):
    """A value as the result file holds it: a number, a text, a label of the closed list, a list, or what
    was counted (map), each bounded."""
    if isinstance(value, Label):
        return {"label": value.code, "with": {name: kept(one, clean) for name, one in value.values.items()}}
    if isinstance(value, dict):
        return {"map": [[kept(name, clean), kept(one, clean)] for name, one in list(value.items())[:40]]}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [kept(one, clean) for one in list(value)[:40]]
    if value is None or (isinstance(value, (int, float)) and not isinstance(value, bool)):
        return value
    return clean(str(value))[:300]


# The named launch profiles. A profile is not a set of knobs: it is how hard a campaign may push one
# kind of target. prudent: a production-like bank environment, slow and capped low. standard: a
# pre-production. lab: the practice target, where speed is free. A target may override the rate
# (maxRate) or the cap (maxRequests); left empty, they come from the profile.
PROFILES = {
    "prudent":  {"rate": 1.0,  "cap": 400,  "brake": True},
    "standard": {"rate": 3.0,  "cap": 1500, "brake": True},
    "lab":      {"rate": 20.0, "cap": 5000, "brake": False},
}


def profile_of(target):
    """The profile a campaign runs under, and the rate and cap it resolves to. The name is the one the
    target declares, or the default for its environment (lab in test, standard otherwise)."""
    name = (target.get("profile") or "").strip()
    if name not in PROFILES:
        name = "lab" if target.get("environment") == "test" else "standard"
    base = PROFILES[name]
    rate, cap = base["rate"], base["cap"]
    raw = (target.get("maxRate") or "").strip()
    if raw:
        try:
            rate = float(raw)
        except ValueError:
            pass
    capraw = (target.get("maxRequests") or "").strip()
    if capraw:
        try:
            cap = max(1, min(100000, int(capraw)))
        except ValueError:
            pass
    return name, max(0.2, min(50.0, rate)), cap


def window_closed(target, now=None):
    """Whether the declared window is closed now: 'before' it opens, 'after' it closes, or '' (open, or
    no window declared). The window is two instants, windowOpens and windowCloses, in ISO 8601 (an hour
    offset or Z). A value the console did not validate is read as no gate, never as a closed one."""
    now = now if now is not None else time.time()
    for field, side in (("windowOpens", "before"), ("windowCloses", "after")):
        raw = (target.get(field) or "").strip()
        if not raw:
            continue
        try:
            moment = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=datetime.timezone.utc)
        stamp = moment.timestamp()
        if (side == "before" and now < stamp) or (side == "after" and now > stamp):
            return side
    return ""


class Run:
    """One campaign on one target: what is known, what was played, what held."""

    def __init__(self, target, catalogue, guide, layers, client=None):
        self.target, self.catalogue, self.guide, self.layers = target, catalogue, guide, list(layers)
        self.scope = Scope(target)
        self.profile_name, rate, cap = profile_of(target)
        self.profile_rate, self.profile_cap = rate, cap
        self.brake_on = PROFILES[self.profile_name]["brake"]
        trust, authority, problem = trust_of(target)
        self.client = client or Client(self.scope, rate, limit=cap, trust=trust, authority=authority,
                                       brake=BRAKE if self.brake_on else None)
        self.declared = set(target.get("stack", []))
        self.discovered = {}            # technology id -> evidence ids
        self.known = {}                 # what the checks need: route, token, issuer metadata...
        self.page = {}                  # the application page read once (url, body, evidence), shared by the front checks
        self.blocked = {}               # a need the target blocked (need -> the evidence of the block), to ask again
        self.recovered = set()          # the blocked needs already asked again, so each is asked at most once more
        self.facts, self.verdicts, self.limits, self.plan, self.capabilities = [], [], [], [], []
        self.notes = []                 # what was missing or left aside, as codes the pages put into words
        self.forced = {}                # check id -> who asked for it (human, llm) though the engine would leave it aside
        self.decisions = []             # who decided what, as codes and counts: the trace of the steering
        self.accounts_read = set()      # the test accounts whose secret was already asked for
        # How the target words a refusal it answers with status 200, as the person declared it.
        self.refusals = [text.strip().lower() for text in (target.get("assistantRefusals") or "").split("\n") if text.strip()]
        self.settled = False
        self.started = time.time()
        if problem:
            self.note(problem, "caRef")             # the authority the target declares could not be read
        for row in target.get("services") or []:
            self.known.setdefault(row.get("kind"), row.get("url"))      # the first address of each kind
        for layer in self.layers:
            for read in PREPARE.get(layer, ()):
                read(self)

    def declined(self, answer):
        """Whether a 2xx answer is a refusal in words: it holds one of the texts the target declares."""
        return 200 <= answer.status < 300 and any(text in answer.body.lower() for text in self.refusals)

    def settle(self):
        """A target that stops the caller answers 403 or 429 to everything from then on. A check played
        after that held nothing: it was not answered. When the run ends on such answers, an exchange that
        was answered before is sent again. Refused now, the held verdicts that rest only on those answers
        become limits, and the result says where the target stopped."""
        if self.settled:
            return
        self.settled = True
        records = [record for record in self.client.evidence if record["method"] != "TLS"]     # a handshake is not an answer of the front
        tail = 0
        while tail < len(records) and records[-1 - tail]["status"] in BLOCKED:
            tail += 1
        if tail < BLOCKED_TAIL or tail == len(records):
            return                      # no such end, or nothing else was ever answered: that is the rule of the target
        first = len(records) - tail
        before = next((r for r in records[:first] if r["method"] == "GET" and not r["sent"] and not r["sentBody"]
                       and r["status"] and r["status"] not in BLOCKED and "<" not in r["url"]), None)
        if before is None:
            return                      # no exchange to confirm with
        try:
            again = self.client.send("GET", before["url"], note="an exchange answered before, sent again (control)", control=True)
        except (OutOfScope, Braked):
            return
        if again.status not in BLOCKED:
            return
        blocked, kept = {r["id"] for r in records[first:]}, []
        for verdict in self.verdicts:
            if verdict["ok"] and verdict["evidence"] and set(verdict["evidence"]) <= blocked:
                detail = seen("STOPPED_BY_TARGET", status=again.status, probe=tail)
                # Not judged is not held: the limit is open, for a person to look at.
                self.limits.append({"finding": verdict["finding"], "name": verdict["name"], "held": False,
                                    "detail": self.client.clean(detail)[:900], "evidence": verdict["evidence"], **self.observed(detail)})
            else:
                kept.append(verdict)
        self.verdicts = kept
        self.note("stopped_by_target", records[first]["id"])

    def note(self, code, about=""):
        self.notes.append({"code": code, "about": self.client.clean(about)[:200]})

    def recover(self, missing):
        """For a missing need the target blocked, ask once more, now. A brake that has since let go then
        restores it; a target still blocking leaves it blocked, and the check will say the target stopped."""
        for need in missing:
            if need in self.blocked and need not in self.recovered and need in RECOVER:
                self.recovered.add(need)
                try:
                    RECOVER[need](self)
                except (OutOfScope, Braked):
                    pass                            # still out of reach: the need stays blocked

    def recover_blocked(self, say=lambda text: None):
        """A late pass, after the checks stage. The in-loop recover asks again the moment a dependent
        check is reached, which on a front that penalises a burst is still inside the penalty. This pass
        asks once more now, when the target has had the whole campaign to let a rate penalty go, and
        replays the checks a restored need was stopping. A need still blocked stays a stated stop that a
        resume replays; a need with no recoverer (a read the target blocks, not the issuer metadata) was
        already written as a stop and is left to the resume."""
        restored = set()
        for need in list(self.blocked):
            if need in RECOVER:
                self.recovered.discard(need)
                self.recover([need])
                if self.known.get(need):
                    restored.add(need)
        if not restored:
            return
        for entry in CHECKS:
            if entry["layer"] not in self.layers or entry["stage"] != "checks":
                continue
            row = next((r for r in self.plan if r["check"] == entry["id"]), None)
            if not row or row["state"] != "skipped" or not (set(entry["needs"]) & restored):
                continue
            if any(not self.known.get(need) for need in entry["needs"]):
                continue
            say(f"   {entry['id']} (played after the target let go)")
            row.update(state="played", reason="")
            try:
                entry["run"](self)
            except Braked:
                row.update(state="skipped", reason="stopped_by_target")
            except OutOfScope as e:
                row.update(state="skipped", reason="out_of_scope")
                say(f"   {entry['id']}: not played, outside the declared addresses: {self.client.clean(e)}")

    # --- what is known ---

    def stack(self):
        return self.declared | set(self.discovered)

    def fact(self, kind, value, evidence=(), technology=None):
        """Something learned about the target: a code the pages put into words, and the value seen.
        With a technology of the closed lists, it joins the stack."""
        self.facts.append({"kind": kind, "value": self.client.clean(value)[:300], "evidence": list(evidence)[:3],
                           "technology": technology, "declared": technology in self.declared if technology else None})
        if technology and technology not in self.declared:
            self.discovered.setdefault(technology, list(evidence)[:3])

    # --- what held ---

    def name(self, group, key):
        return self.guide["groups"][group]["checks"][key]["en"]

    def proof_of(self, detail):
        """How well a failed verdict is demonstrated, read from the observation it carries. proven: a
        differential against a control, or a body read. signal: a status or a single signal, to confirm.
        declared: read from the target's own metadata or token. present: a header or a posture. The level
        lives with the observation in observed.json; an unlisted one is a signal."""
        code = detail.code if isinstance(detail, Seen) else None
        return OBSERVED["observations"].get(code, {}).get("proof", "signal") if code else "signal"

    def verdict(self, group, key, ok, detail="", evidence=(), grants=None):
        """One check. ok: the defense held. grants: what an attacker gains when it did not. A capability is
        attached only when the failure is proven or a signal: a posture or a declared setting proves no
        foothold, so it grants nothing an attacker can use in a chain."""
        level = None if ok else self.proof_of(detail)
        self.verdicts.append({"finding": group, "name": self.name(group, key), "ok": bool(ok),
                              "detail": "" if ok else self.client.clean(detail)[:900], "evidence": list(evidence)[:4],
                              **({} if ok else {"proof": level, **self.observed(detail)})})
        if not ok and grants and level in ("proven", "signal"):
            self.capabilities.append({"id": grants, "by": group, "check": self.name(group, key), "evidence": list(evidence)[:4]})

    def limit(self, group, key, held, detail="", evidence=()):
        """Something to look at that is not counted: an observation, or a case no check could settle."""
        self.limits.append({"finding": group, "name": self.name(group, key), "held": bool(held),
                            "detail": self.client.clean(detail)[:900], "evidence": list(evidence)[:4], **self.observed(detail)})

    def observed(self, detail):
        """The code and the values of what was seen, for the pages. An older check that wrote a text has none."""
        if not isinstance(detail, Seen):
            return {}
        return {"observed": {"code": detail.code, "values": {name: kept(value, self.client.clean) for name, value in detail.values.items()}}}

    # --- what is played ---

    def selected(self, entry):
        return not entry["selectedBy"] or bool(set(entry["selectedBy"]) & self.stack())

    def play(self, stage, only=None, say=print, chosen_by="human"):
        """Plays the checks of one stage. The engine leaves aside an optional check and one no technology
        calls for, unless it was asked for (forced). only: what is kept of the rest, when someone chose."""
        for entry in CHECKS:
            if entry["layer"] not in self.layers or entry["stage"] != stage:
                continue
            asked = self.forced.get(entry["id"])
            row = {"check": entry["id"], "group": entry["group"], "layer": entry["layer"], "state": "played", "reason": "",
                   "selectedBy": sorted(set(entry["selectedBy"]) & self.stack()), "by": asked or "engine"}
            self.plan.append(row)
            if not asked and entry.get("optional"):
                row.update(state="skipped", reason="optional")
            elif not asked and not self.selected(entry):
                row.update(state="skipped", reason="not_in_context")
            elif only is not None and entry["id"] not in only:
                row.update(state="skipped", reason="not_chosen", by=chosen_by)
            else:
                missing = [need for need in entry["needs"] if not self.known.get(need)]
                if missing:
                    self.recover(missing)           # a need lost to a block may be read again now
                    missing = [need for need in entry["needs"] if not self.known.get(need)]
                if missing:
                    # A need the target blocked is a stop to state, not a silent skip: resume replays it.
                    stopped = any(need in self.blocked for need in missing)
                    row.update(state="skipped", reason="stopped_by_target" if stopped else "needs:" + ",".join(missing))
            if row["state"] == "skipped":
                continue
            say(f"   {entry['id']}")
            try:
                entry["run"](self)
            except Braked:
                row.update(state="skipped", reason="stopped_by_target")
                say(f"   {entry['id']}: not played, the target stopped the caller")
            except OutOfScope as e:
                row.update(state="skipped", reason="out_of_scope")
                say(f"   {entry['id']}: not played, outside the declared addresses: {self.client.clean(e)}")

    def profile(self):
        """The declared launch profile, as the report and the plan show it: the rule the campaign ran
        under, and the coordination a defender needs to tie an alert to this test instead of cutting it.
        rate and cap are what the engine applied; the rest is declared and never enforced on the target."""
        target = self.target
        return {"name": self.profile_name, "rate": round(self.profile_rate, 2), "cap": self.profile_cap,
                "window": {"text": target.get("window", ""), "opens": target.get("windowOpens", ""),
                           "closes": target.get("windowCloses", "")},
                "source": target.get("testSource", ""), "authorization": target.get("authorizationRef", ""),
                "contact": target.get("contact", ""), "origin": target.get("origin", ""),
                "destructive": bool(target.get("destructive")), "userAgent": "lab-console-check",
                "brake": {"on": self.brake_on, "stopAt": BRAKE["stop"]},
                "accounts": [{"name": a.get("name", ""), "role": a.get("role", "")} for a in target.get("accounts", [])]}

    def journal(self):
        """A timestamped line of what the campaign did, for a SOC to read alongside its own alerts: when
        it started, each time the brake acted, when it ended. Engine actions, not the target's answers."""
        events = [{"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started)), "code": "started"}]
        events += self.client.brakeLog
        events.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "code": "finished",
                       "requests": len(self.client.evidence)})
        return events

    def chains(self):
        """The attack paths the capability ledger composes. No request is sent: it reads what held."""
        from engine import chains
        return chains.build(self)

    def result(self, steering):
        self.settle()
        passed = sum(v["ok"] for v in self.verdicts)
        # The headline: attacks proven, signals to confirm, and what was declared or is a mere posture.
        # passed/total stays below, for the inside. coverage: what was played of what applied to the target.
        # A check the target cut off applied to it and was not played: it weighs on the coverage.
        proof = {level: sum(1 for v in self.verdicts if not v["ok"] and v.get("proof") == level)
                 for level in ("proven", "signal", "declared", "present")}
        played = sum(1 for row in self.plan if row["state"] == "played")
        applicable = sum(1 for row in self.plan if row["state"] == "played"
                         or row["reason"].startswith("needs:")
                         or row["reason"] in ("out_of_scope", "not_chosen", "stopped_by_target"))
        target = self.target
        return {"kind": "campaign", "target": {"id": target["id"], "name": target["name"], "environment": target["environment"]},
                "steering": steering, "layers": self.layers, "passed": passed, "total": len(self.verdicts),
                "proof": proof, "coverage": {"played": played, "applicable": applicable},
                "verdicts": self.verdicts, "limits": self.limits, "plan": self.plan,
                "stack": {"declared": sorted(self.declared), "discovered": sorted(self.discovered)},
                "facts": self.facts, "notes": self.notes, "capabilities": self.capabilities, "chains": self.chains(),
                "decisions": self.decisions,
                "profile": self.profile(),
                "journal": self.journal(),
                "requests": len(self.client.evidence),
                "evidence": self.client.evidence,
                "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started)),
                "durationSeconds": round(time.time() - self.started)}
