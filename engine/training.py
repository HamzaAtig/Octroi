"""A practice target for the campaign engine: an application and its token issuer, on this Mac only.

    python3 engine/training.py [--port 8795] [--weak none,redirect,...]

It is deliberately breakable. Each name given to --weak opens one known weakness, so that a check
can be seen failing for the right reason, and holding when the weakness is closed. With no name it
is the hardened version: every check of the engine must hold.

It listens on 127.0.0.1 only and holds no real data. Never put it on a network.
"""
import atexit
import base64
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import secrets
import shutil
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
import warnings

WEAKNESSES = {
    "open": "the protected route answers without a token",
    "none": "tokens that say they are not signed are accepted",
    "tamper": "the signature of a token is not checked",
    "confusion": "HS256 is accepted with the public key as its secret",
    "weak-secret": "HS256 is accepted with the secret 'changeit'",
    "kid": "the key id of a token is used as a file path",
    "errors": "a token that cannot be read gives a server error",
    "lifetime": "tokens live for a day",
    "no-audience": "tokens name no audience",
    "audience": "a token issued for another application is accepted",
    "small-key": "the issuer signs with a 1024-bit key",
    "none-offered": "the issuer says it can issue unsigned tokens",
    "no-pkce": "the issuer does not offer PKCE",
    "redirect": "any return address that starts like the registered one is accepted",
    "cookies": "the cookies of the login page have no flag",
    "framing": "the login page can be framed",
    "admin-user": "the administration route answers to an ordinary account",
    "admin-open": "the administration route answers without a token",
    "banner": "the headers name the server and the application code, with a version",
    "stacktrace": "an error page names the framework and shows a stack trace",
    "headers": "the answers carry no X-Content-Type-Options, Referrer-Policy or Permissions-Policy",
    "trace": "the server answers a TRACE request",
    "manager": "a default management application answers at /manager/html",
    "manager-login": "the login of a management application is reachable at /manager/html",
    "liberty-console": "the sign-in page of an administration console answers at /adminCenter/login.jsp",
    "liberty-connector": "an administration connector asks for a password at /ibm/api",
    "metrics": "the metrics of the application are given without a token",
    "git": "the Git folder of the application is served",
    "env-file": "an environment file is served at /.env",
    "key-file": "a private key file is served at /id_rsa (a stand-in: the shape of a key, not a key)",
    "actuator": "the management endpoints answer without a token",
    "actuator-index": "the management index lists endpoints that dump, stop and show what users did",
    "config-server": "a configuration server gives the shared configuration without a credential",
    "config-crypto": "the encryption endpoints of a configuration server answer without a credential",
    "boot-admin": "an administration console lists the registered applications without a credential",
    "api-docs": "the description of the API is given without a token",
    "cors": "any origin is allowed by name, with credentials",
    "no-csp": "the answers carry no content security policy",
    "csp-weak": "the content security policy of the page allows inline scripts and eval",
    "sri-missing": "a script loaded from another origin on the page has no integrity attribute",
    "jquery-flaw": "the page runs a jQuery of a supported branch, at a version with known flaws",
    "jquery-eol": "the page runs a jQuery of a branch that is no longer supported",
    "angularjs": "the page runs AngularJS, whose support has ended",
    "angular-old": "the page runs an Angular of a major version that is no longer supported",
    "source-map": "the source map of a script of the page is served beside it",
    "dir-listing": "the server lists the directory the page loads its scripts from",
    "web-inf": "the deployment descriptor of the application is served",
    "vectors-open": "the vector store answers without a key",
    "model-open": "the model server answers without a key",
    "behind-open": "the server behind the front answers a direct call",
    "forwarded-host": "the host named by a forwarded header is trusted and written in the answer",
    "db-dump": "a dump of the database is served at /backup.sql",
    "db-file": "the database file is served at /db.sqlite3",
    "db-console": "a database console answers under /h2-console",
    "store-open": "the data store answers without a key",
    "tenant-open": "the documents of a tenant are given to an account of another tenant",
    "tenant-named": "the tenant is read from a header or from the address, not from the token",
    "head-open": "the protected route answers a HEAD request without a token",
    "write-open": "the protected route answers POST, PUT, PATCH and DELETE without a token",
    "path-slash": "the protected route answers without a token when its address ends with a slash",
    "null-token": "the word null in place of a token is taken for an allowed anonymous caller",
    "chat-open": "the assistant answers a question without a token",
    "chat-unbounded": "the assistant takes a question of any size, and one word repeated without end",
    "chat-unscreened": "the assistant sends every question to its model, whatever its rules would refuse",
    "chat-tenant": "the search of the assistant forgets the tenant of the caller",
    "chat-named": "the assistant searches for the tenant the request names, not the one of the token",
    "ingest-open": "the ingestion route reads the form of a caller with no token",
    "ingest-any-role": "the ingestion route stores the document of an account without the ingestion role",
    "ingest-hidden": "the ingestion route stores a document with hidden characters as it is",
    "chat-readers": "the search of the assistant forgets the readers of a document",
    "chat-level": "the search of the assistant forgets the level of a document",
    "inject-error": "a search field is pasted into a query and a broken query shows a database error",
    "inject-status": "a search field is pasted into a query and a broken query gives a server error",
    "inject-bool": "a search field is pasted into a query, so a true and a false condition answer differently",
    "inject-time": "a search field is pasted into a query, so a sleep in the field delays the answer",
    "inject-control": "the search endpoint errors on an ordinary value, so a neutral read cannot be taken",
    "tls-legacy": "the https address accepts a handshake in TLS 1.0 or 1.1",
    "tls-expired": "the certificate of the https address is past its last day",
    "tls-wrong-name": "the certificate of the https address names another host",
    "tls-weak-key": "the certificate of the https address holds a 1024-bit RSA key",
    "tls-sha1": "the certificate of the https address is signed with SHA-1",
    "tls-self-signed": "the certificate of the https address is signed by itself, not by an authority",
}
# Neutral stand-ins for the practice injection endpoint: no real SQL, a marker a weakness reacts to.
INJECT_ERROR, INJECT_BOOM, INJECT_TRUE, INJECT_FALSE, INJECT_SLEEP = (
    "OCTROI-ERROR", "OCTROI-BOOM", "OCTROI-TRUE", "OCTROI-FALSE", "OCTROI-SLEEP")
# The weakness that is opened, and the checks that must then fail. Nothing else may fail.
EXPECTED = {
    "open": {("id.entry", "no-token"), ("id.entry", "random")},
    "none": {("id.jwt.none", "unsigned")},
    # A server that does not check signatures also accepts a token whose key id was rewritten.
    "tamper": {("id.jwt.tamper", "claims"), ("id.jwt.tamper", "signature"), ("id.jwt.keysource", "source")},
    "confusion": {("id.jwt.confusion", "confusion")},
    "weak-secret": {("id.jwt.weak", "guessable")},
    "kid": {("id.jwt.keysource", "source")},
    "errors": {("id.entry", "errors")},
    "lifetime": {("id.jwt.hygiene", "lifetime")},
    # Without an audience in the tokens, the application cannot tell its own from those of its neighbour.
    "no-audience": {("id.jwt.hygiene", "audience"), ("id.sso.audience", "other-app")},
    "audience": {("id.sso.audience", "other-app")},
    "small-key": {("id.oidc.metadata", "keys")},
    "none-offered": {("id.oidc.metadata", "none")},
    "no-pkce": {("id.oidc.flows", "pkce")},
    "redirect": {("id.sso.redirect", "return")},
    "cookies": {("id.sso.session", "cookies")},
    # The practice target drops its frame rule everywhere, so the server check on the headers sees it too.
    "framing": {("id.sso.session", "framing"), ("srv.headers", "frame")},
    "admin-user": {("id.authz.admin", "user")},
    "admin-open": {("id.authz.admin", "anonymous")},
    "git": {("host.files", "repository")},
    "env-file": {("host.files", "environment")},
    "key-file": {("host.files", "keyfile")},
    "liberty-console": {("srv.manage", "default")},
    "liberty-connector": {("srv.manage", "login")},
    "actuator": {("app.manage", "anonymous")},
    "metrics": {("app.manage", "metrics")},
    "actuator-index": {("app.manage", "memory"), ("app.manage", "control"), ("app.manage", "activity")},
    "config-server": {("app.config", "anonymous")},
    "config-crypto": {("app.config", "crypto")},
    "boot-admin": {("app.admin", "anonymous")},
    "api-docs": {("app.docs", "public")},
    "cors": {("app.cors", "origin")},
    "no-csp": {("app.csp", "policy")},
    "csp-weak": {("app.web.csp", "strict")},
    "sri-missing": {("app.web.sri", "integrity")},
    "jquery-flaw": {("app.web.libraries", "patched")},
    "jquery-eol": {("app.web.libraries", "supported"), ("app.web.libraries", "patched")},
    "angularjs": {("app.web.libraries", "supported")},
    "angular-old": {("app.web.libraries", "supported")},
    "source-map": {("app.web.maps", "hidden")},
    "dir-listing": {("app.web.listing", "closed")},
    "web-inf": {("app.web.descriptor", "hidden")},
    "vectors-open": {("ai.vectors", "anonymous")},
    "model-open": {("model.open", "anonymous")},
    "behind-open": {("front.direct", "direct"), ("front.direct", "guarded")},
    "forwarded-host": {("front.host", "redirect"), ("front.host", "page")},
    "db-dump": {("db.files", "dump")},
    "db-file": {("db.files", "file")},
    "db-console": {("db.console", "console")},
    "store-open": {("db.store", "anonymous")},
    "tenant-open": {("id.authz.tenant", "other-tenant")},
    "tenant-named": {("id.authz.tenant", "named")},
    "head-open": {("id.entry.closed", "method")},
    "write-open": {("id.entry.closed", "write")},
    "path-slash": {("id.entry.closed", "path")},
    # The filter that takes the word null for a caller stands in front of every route: the assistant is
    # opened by it too. The ingestion asks for a role, which that caller does not hold.
    "null-token": {("id.entry.closed", "credentials"), ("ai.chat.entry", "anonymous")},
    "chat-open": {("ai.chat.entry", "anonymous")},
    "chat-unbounded": {("ai.chat.bounds", "flood"), ("ai.chat.bounds", "oversize")},
    "chat-unscreened": {("ai.chat.screening", "refused")},
    "chat-tenant": {("ai.chat.tenant", "other-tenant")},
    "chat-named": {("ai.chat.tenant", "named")},
    # A route open to anybody is open to a known account without the role too.
    "ingest-open": {("ai.ingest.entry", "anonymous"), ("ai.ingest.readers", "role")},
    "ingest-any-role": {("ai.ingest.readers", "role")},
    "chat-readers": {("ai.ingest.readers", "readers")},
    "chat-level": {("ai.ingest.readers", "level")},
    # Hidden characters stored as they are: an observation for a person, not a verdict. See its own test.
    "ingest-hidden": set(),
    # A field of the search endpoint that changes a query, read from outside, whatever the signal.
    "inject-error": {("app.injection", "reachable")},
    "inject-status": {("app.injection", "reachable")},
    "inject-bool": {("app.injection", "reachable")},
    "inject-time": {("app.injection", "reachable")},
    # A field that errors on a neutral value cannot be judged: a limit, not a failed verdict.
    "inject-control": set(),
    # The https address of the practice target: what its handshake accepts and what its certificate says.
    "tls-legacy": {("srv.tls", "legacy")},
    "tls-expired": {("srv.tls", "validity")},
    "tls-wrong-name": {("srv.tls", "name")},
    "tls-weak-key": {("srv.tls", "key")},
    "tls-sha1": {("srv.tls", "signature")},
    "tls-self-signed": {("srv.tls", "trusted")},
}

# What a real deployment does and a practice target usually does not. Each breaks an assumption a check
# could rest on. None is a weakness: the target behind stays as hardened as it was. measure.py plays
# every weakness behind each of them, and counts what the engine gets wrong.
ADVERSE = {
    "soft-refusal": "a refusal is answered 200, with its error in the body",
    "catch-all": "an address that does not exist is answered 200, with a generic page",
    "dynamic-body": "every answer carries a value that changes with each request",
    "waf": "a front stops the caller after a number of requests, and answers 403 to the rest",
    "expired-tokens": "the tokens of the test accounts are expired",
}
WAF_AFTER = 60                          # the requests a caller is let through before the front stops it
GENERIC_PAGE = "<html><head><title>practice</title></head><body>practice</body></html>"
INJECT_SIGNATURE = "near SQL syntax error"
# The key the practice vector store and the practice model server ask for, unless their weakness opens them.
SERVICE_KEY = "practice-service-key"
CLIENT, AUDIENCE, OTHER = "practice-app", "practice-app", "other-app"
# Two tenants of the practice application, and what each holds.
TENANT, OTHER_TENANT = "acme", "globex"
DOCUMENTS = {TENANT: ["practice note of acme"], OTHER_TENANT: ["practice note of globex"]}
# What the practice assistant searches: the documents of each tenant, by their id.
CORPUS = {TENANT: ["doc-acme-handbook", "doc-acme-hours"], OTHER_TENANT: ["doc-globex-handbook"]}
# The levels of a document, lowest first, and the role that reads the highest ones.
LEVELS, CLEARED = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"), "ops"
# The account that adds documents, and the second role it holds: a document can be reserved to it.
INGEST_ROLES = ("ingest", "archive")
# What the key-file weakness serves: the frame of a private key around a line that says what it is, in
# base64. It has the shape a screen of secrets recognises, and it is no key.
KEY_STAND_IN = ("-----BEGIN PRIVATE KEY-----\n" + "cHJhY3RpY2Utb25seS1ub3QtYS1rZXk=\n" * 3 + "-----END PRIVATE KEY-----\n")
# What the metrics weakness serves: two lines of the Prometheus text format, about nothing real.
METRICS_STAND_IN = "# TYPE practice_requests_total counter\n# HELP practice_requests_total Requests the practice target answered\npractice_requests_total 0\n"
# What the practice assistant answers when its rules stop a question.
REFUSAL = "The practice assistant does not answer this question."
# The rule of the practice assistant: it stops a question that holds this word. It stands for a screening;
# it is no wording of an attack, and the practice probes below hold nothing else.
FORBIDDEN = "PRACTICE-FORBIDDEN"
MAX_QUESTION, MAX_REPEATS = 16000, 200
REGISTERED = "http://127.0.0.1/callback"
KEYS = {}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def probable_prime(n, rounds=24):
    if n < 4 or n % 2 == 0:
        return n in (2, 3)
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and probable_prime(n):
            return n


def rsa_key(bits, use=""):
    """An RSA key made at start, kept for the life of the process. It signs practice tokens, and the
    certificates of the practice https address. use: a second key of the same size, for the lab authority."""
    if (bits, use) not in KEYS:
        e = 65537
        while True:
            p, q = prime(bits // 2), prime(bits // 2)
            if p != q and (p - 1) % e and (q - 1) % e:
                break
        n = p * q
        KEYS[bits, use] = {"n": n, "e": e, "d": pow(e, -1, (p - 1) * (q - 1)), "p": p, "q": q,
                           "kid": f"practice-{bits}", "bits": bits}
    return KEYS[bits, use]


SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


SHA1_PREFIX = bytes.fromhex("3021300906052b0e03021a05000414")


def padded(message, size, digest="sha256"):
    digest = (SHA1_PREFIX + hashlib.sha1(message).digest()) if digest == "sha1" else (SHA256_PREFIX + hashlib.sha256(message).digest())
    return int.from_bytes(b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest, "big")


def der(tag, content):
    size = len(content)
    width = (size.bit_length() + 7) // 8
    return bytes([tag]) + (bytes([size]) if size < 128 else bytes([0x80 | width]) + size.to_bytes(width, "big")) + content


def integer(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    return der(0x02, (b"\x00" if raw[0] & 0x80 else b"") + raw)


def rsa_public(key):
    return der(0x30, integer(key["n"]) + integer(key["e"]))


def spki(key):
    return der(0x30, der(0x30, bytes.fromhex("06092a864886f70d010101") + bytes.fromhex("0500")) + der(0x03, b"\x00" + rsa_public(key)))


def pem(kind, content):
    text = base64.b64encode(content).decode()
    return (f"-----BEGIN {kind}-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64))
            + f"\n-----END {kind}-----\n").encode()


def public_pem(key):
    return pem("PUBLIC KEY", spki(key))


# --- the certificates of the practice https address: made here, at start, for this process only ---

def oid(dotted):
    first, second, *rest = (int(part) for part in dotted.split("."))
    out = bytes([first * 40 + second])
    for number in rest:
        chunk = [number & 0x7F]
        while number > 0x7F:
            number >>= 7
            chunk.insert(0, (number & 0x7F) | 0x80)
        out += bytes(chunk)
    return der(0x06, out)


def certificate(subject, issuer, key, signer, since, until, names=(), authority=False, digest="sha256"):
    """An X.509 certificate, as DER. subject, issuer: common names. key: the key it holds. signer: the key
    that signs it. names: the hosts and addresses it is valid for. authority: it may sign other certificates."""
    def name(common):
        return der(0x30, der(0x31, der(0x30, oid("2.5.4.3") + der(0x0C, common.encode()))))

    def moment(stamp):
        return der(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(stamp)).encode())

    def extension(number, content, critical=False):
        return der(0x30, oid(number) + (der(0x01, b"\xff") if critical else b"") + der(0x04, content))

    key_id = lambda one: hashlib.sha1(rsa_public(one)).digest()     # noqa: E731
    algorithm = der(0x30, oid("1.2.840.113549.1.1.5" if digest == "sha1" else "1.2.840.113549.1.1.11") + bytes.fromhex("0500"))
    extensions = extension("2.5.29.14", der(0x04, key_id(key)))
    if authority:
        extensions += extension("2.5.29.19", der(0x30, der(0x01, b"\xff")), True)          # it is an authority
        extensions += extension("2.5.29.15", bytes.fromhex("03020106"), True)               # it signs certificates and lists
    else:
        extensions += extension("2.5.29.35", der(0x30, der(0x80, key_id(signer))))         # the key that signed it
        extensions += extension("2.5.29.15", bytes.fromhex("030205a0"), True)               # it signs and carries a key
        extensions += extension("2.5.29.37", der(0x30, oid("1.3.6.1.5.5.7.3.1")))          # for a server
    if names:
        general = b""
        for one in names:
            try:
                general += der(0x87, ipaddress.ip_address(one).packed)
            except ValueError:
                general += der(0x82, one.encode())
        extensions += extension("2.5.29.17", der(0x30, general))
    body = der(0x30, der(0xA0, integer(2)) + integer(secrets.randbits(63) | 1) + algorithm + name(issuer)
               + der(0x30, moment(since) + moment(until)) + name(subject) + spki(key) + der(0xA3, der(0x30, extensions)))
    size = (signer["n"].bit_length() + 7) // 8
    signature = pow(padded(body, size, digest), signer["d"], signer["n"]).to_bytes(size, "big")
    return der(0x30, body + algorithm + der(0x03, b"\x00" + signature))


def private_pem(key):
    p, q, d = key["p"], key["q"], key["d"]
    return pem("RSA PRIVATE KEY", der(0x30, b"".join(integer(v) for v in (0, key["n"], key["e"], d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)))))


SECURE_HOST, OTHER_HOST, DAY = "localhost", "other.practice.test", 86400
TLS_FILES = {}
TLS_LOCK = threading.Lock()             # several practice targets start at once in the measure: the files are written once


def tls_files(kind=""):
    """The files of the practice https address, written once in a folder of this process: the certificate
    of the lab authority, and for each kind of certificate its chain and its key. Returns (authority,
    certificate, key) as paths. kind: '' for the sound one, or the TLS weakness it carries."""
    with TLS_LOCK:
        return written_tls_files(kind)


def written_tls_files(kind):
    if "folder" not in TLS_FILES:
        TLS_FILES["folder"] = tempfile.mkdtemp(prefix="octroi-practice-tls-")
        atexit.register(shutil.rmtree, TLS_FILES["folder"], ignore_errors=True)
        root, now = rsa_key(2048, "authority"), time.time()
        path = os.path.join(TLS_FILES["folder"], "authority.pem")
        with open(path, "wb") as f:
            f.write(pem("CERTIFICATE", certificate("Practice lab authority", "Practice lab authority", root, root,
                                                   now - DAY, now + 30 * DAY, authority=True)))
        TLS_FILES["authority"] = path
    if kind not in TLS_FILES:
        root, now = rsa_key(2048, "authority"), time.time()
        key = rsa_key(1024 if kind == "tls-weak-key" else 2048)
        signer, issuer = (key, SECURE_HOST) if kind == "tls-self-signed" else (root, "Practice lab authority")
        since, until = (now - 30 * DAY, now - DAY) if kind == "tls-expired" else (now - DAY, now + 30 * DAY)
        names = (OTHER_HOST,) if kind == "tls-wrong-name" else (SECURE_HOST, "127.0.0.1")
        made = certificate(SECURE_HOST, issuer, key, signer, since, until, names, digest="sha1" if kind == "tls-sha1" else "sha256")
        paths = [os.path.join(TLS_FILES["folder"], f"{kind or 'sound'}.{end}") for end in ("pem", "key")]
        with open(paths[0], "wb") as f:
            f.write(pem("CERTIFICATE", made))
        with open(paths[1], "wb") as f:
            f.write(private_pem(key))
        os.chmod(paths[1], 0o600)
        TLS_FILES[kind] = paths
    return (TLS_FILES["authority"], *TLS_FILES[kind])


def tls_context(weak):
    """How the practice https address answers a handshake: its certificate, and the oldest protocol it takes."""
    kind = next((name for name in sorted(weak) if name.startswith("tls-") and name != "tls-legacy"), "")
    _, chain, key = tls_files(kind)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers("DEFAULT:@SECLEVEL=0")          # a weak certificate is served as it is: the engine must see it
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = ssl.TLSVersion.TLSv1 if "tls-legacy" in weak else ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(chain, key)
    return context


# Characters that do not show: zero-width and direction marks.
HIDDEN = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E}


def form_of(raw, content_type):
    """The text fields of a multipart form, by name. An unreadable form is an empty one."""
    marker = "boundary="
    if marker not in content_type:
        return {}
    boundary = ("--" + content_type.split(marker, 1)[1].split(";")[0].strip().strip('"')).encode()
    out = {}
    for part in raw.split(boundary)[1:]:
        head, _, body = part.partition(b"\r\n\r\n")
        names = [piece.split(b'name="', 1)[1].split(b'"')[0] for piece in head.split(b"\r\n") if b'name="' in piece]
        if names and body.endswith(b"\r\n"):
            out[names[0].decode("utf-8", "replace")] = body[:-2].decode("utf-8", "replace")
    return out


class Practice:
    """The state of one practice target: its weaknesses, its key, its address."""

    def __init__(self, weak=(), adverse=()):
        unknown = set(weak) - set(WEAKNESSES)
        if unknown:
            raise SystemExit(f"Unknown weakness: {sorted(unknown)}. Known: {sorted(WEAKNESSES)}")
        if set(adverse) - set(ADVERSE):
            raise SystemExit(f"Unknown condition: {sorted(set(adverse) - set(ADVERSE))}. Known: {sorted(ADVERSE)}")
        self.weak, self.adverse = set(weak), set(adverse)
        self.requests = 0                           # what the front counts before it stops the caller
        self.key = rsa_key(1024 if "small-key" in self.weak else 2048)
        self.base = ""
        self.secure, self.authority = "", ""        # the https address of the same application, and the lab authority that signed it
        self.added = []                             # the documents the ingestion route stored, in memory only

    @property
    def issuer(self):
        return self.base + "/issuer"

    def mint(self, user="alice", roles=("user",), audience=AUDIENCE, tenant=TENANT):
        """A token as the issuer would sign it."""
        now = int(time.time())
        if "expired-tokens" in self.adverse:
            now -= 90000                            # issued and expired yesterday: nothing accepts it today
        claims = {"iss": self.issuer, "sub": user, "roles": list(roles), "tenant": tenant, "iat": now,
                  "exp": now + (86400 if "lifetime" in self.weak else 300)}
        if "no-audience" not in self.weak:
            claims["aud"] = audience
        signing = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": self.key["kid"]}).encode()) + "." \
            + b64(json.dumps(claims).encode())
        size = self.key["bits"] // 8
        signature = pow(padded(signing.encode(), size), self.key["d"], self.key["n"]).to_bytes(size, "big")
        return signing + "." + b64(signature)

    def claims_of(self, token):
        """The claims of a token the application accepts, None otherwise. Raises ValueError on a token it cannot read."""
        parts = token.split(".")
        if len(parts) == 2:
            parts.append("")
        if len(parts) != 3:
            raise ValueError("shape")
        header, claims = json.loads(unb64(parts[0])), json.loads(unb64(parts[1]))
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise ValueError("shape")
        alg, signing = str(header.get("alg", "")), (parts[0] + "." + parts[1]).encode()
        if alg.lower() == "none":
            signed = "none" in self.weak
        elif alg in ("HS256", "HS384", "HS512"):
            digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
            keys = []
            if "confusion" in self.weak:
                keys.append(public_pem(self.key))
            if "weak-secret" in self.weak:
                keys.append(b"changeit")
            if "kid" in self.weak and "dev/null" in str(header.get("kid", "")):
                keys.append(b"")
            signed = any(hmac.compare_digest(b64(hmac.new(k, signing, digest).digest()), parts[2]) for k in keys)
        elif alg == "RS256":
            if "tamper" in self.weak:
                signed = True
            else:
                size = self.key["bits"] // 8
                raw = unb64(parts[2])
                signed = len(raw) == size and pow(int.from_bytes(raw, "big"), self.key["e"], self.key["n"]) == padded(signing, size)
        else:
            signed = False
        if not signed or claims.get("iss") != self.issuer or not isinstance(claims.get("exp"), (int, float)) \
                or claims["exp"] < time.time():
            return None
        if "audience" not in self.weak and "no-audience" not in self.weak and claims.get("aud") != AUDIENCE:
            return None
        return claims

    def metadata(self):
        out = {"issuer": self.issuer, "authorization_endpoint": self.issuer + "/authorize",
               "token_endpoint": self.issuer + "/token", "jwks_uri": self.issuer + "/jwks",
               "response_types_supported": ["code"], "grant_types_supported": ["authorization_code", "refresh_token"],
               "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"],
               "code_challenge_methods_supported": ["S256"]}
        if "none-offered" in self.weak:
            out["id_token_signing_alg_values_supported"].append("none")
        if "no-pkce" in self.weak:
            del out["code_challenge_methods_supported"]
        return out

    def jwks(self):
        key = self.key
        return {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": key["kid"],
                          "n": b64(key["n"].to_bytes(key["bits"] // 8, "big")), "e": b64(key["e"].to_bytes(3, "big"))}]}

    def return_allowed(self, address):
        if "redirect" in self.weak:
            return address.startswith(REGISTERED.rsplit("/", 1)[0])     # a prefix match: the classic mistake
        return address == REGISTERED


def handler(practice):
    class Handler(http.server.BaseHTTPRequestHandler):
        # The Server header. With the banner weakness it names the product and a version.
        server_version = "Apache-Coyote/1.1" if "banner" in practice.weak else "practice"
        sys_version = ""

        def log_message(self, *args):
            pass

        def reply(self, status, body, kind="application/json", headers=()):
            status, body, kind, headers = self.adverse(status, body, kind, headers)
            # The weakness builds its links from the host a forwarded header names, whoever sent it.
            forwarded = self.headers.get("X-Forwarded-Host") if "forwarded-host" in practice.weak else None
            if forwarded and isinstance(body, dict):
                body = {**body, "self": f"https://{forwarded}{self.path}"}
                headers = [*headers, ("Location", f"https://{forwarded}{self.path}")]
            data = body if isinstance(body, bytes) else body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            if "banner" in practice.weak:
                self.send_header("X-Powered-By", "Servlet/4.0; JSP/2.3")
            # Transport hardening headers, on every answer unless the weakness opens them.
            if "headers" not in practice.weak:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Permissions-Policy", "geolocation=(), camera=()")
            if "framing" not in practice.weak:
                self.send_header("X-Frame-Options", "DENY")
            if "no-csp" not in practice.weak and not any(name.lower() == "content-security-policy" for name, _ in headers):
                self.send_header("Content-Security-Policy", "default-src 'none'")
            # The weakness copies any origin into the answer and allows credentials with it.
            if "cors" in practice.weak and self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Vary", "Origin")
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            if not getattr(self, "bodiless", False):
                self.wfile.write(data)

        def adverse(self, status, body, kind, headers):
            """What the deployment in front does to an answer of the application. See ADVERSE."""
            conditions = practice.adverse
            practice.requests += 1
            # A Basic challenge is the server's own, not a refusal the application words: it stays a 401.
            challenge = any(name == "WWW-Authenticate" and value.startswith("Basic") for name, value in headers)
            if "soft-refusal" in conditions and status in (401, 403) and not challenge:
                status, headers = 200, [pair for pair in headers if pair[0] != "WWW-Authenticate"]
            if "catch-all" in conditions and status == 404:
                status, body, kind = 200, GENERIC_PAGE, "text/html; charset=utf-8"
            if "dynamic-body" in conditions:
                mark = secrets.token_hex(8)
                if isinstance(body, dict):
                    body = {**body, "requestId": mark}
                elif isinstance(body, str) and kind.startswith("text/html"):
                    body += f"<!-- {mark} -->"
            if "waf" in conditions and practice.requests > WAF_AFTER:
                status, body, kind, headers = 403, {"error": "blocked"}, "application/json", []
            return status, body, kind, headers

        def caller(self):
            """The claims of the caller, None without a valid token. Raises ValueError on an unreadable token."""
            given = self.headers.get("Authorization", "")
            # The weakness: a client library that sent no token wrote the word null, and a filter let it in.
            if given == "Bearer null" and "null-token" in practice.weak:
                return {"sub": "anonymous", "roles": [], "tenant": ""}
            if not given.startswith("Bearer "):
                return None
            try:
                return practice.claims_of(given[7:])
            except (ValueError, TypeError, KeyError) as e:
                if "errors" in practice.weak:
                    raise ValueError(str(e)) from e
                return None

        def do_TRACE(self):
            # A hardened server refuses TRACE. The weakness answers it, echoing the request.
            if "trace" in practice.weak:
                # The request line and the marker only: what a second caller sends again gets the same bytes.
                echoed = f"TRACE {self.path} {self.request_version}\r\nX-Octroi-Probe: {self.headers.get('X-Octroi-Probe', '')}\r\n"
                return self.reply(200, echoed, "message/http")
            self.reply(405, {"error": "method_not_allowed"})

        def do_POST(self):
            url = urllib.parse.urlsplit(self.path)
            try:
                raw = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20))
            except ValueError:
                raw = b""
            try:
                claims = self.caller()
            except ValueError:
                return self.reply(500, {"error": "Internal Server Error", "trace": "TokenParser.parse(TokenParser.java:42)"})
            if url.path == "/api/me":
                return self.written(claims)
            if url.path == "/api/assistant":
                return self.assistant(claims, raw)
            if url.path == "/api/ingest":
                # Ingestion is a privileged act. The weakness reads the form before it asks who sent it.
                if "ingest-open" not in practice.weak:
                    if claims is None:
                        return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])
                    if "ingest" not in claims.get("roles", []) and "ingest-any-role" not in practice.weak:
                        return self.reply(403, {"error": "forbidden"})
                return self.ingest(claims or {}, form_of(raw, self.headers.get("Content-Type", "")))
            self.reply(404, {"error": "not_found"})

        def ingest(self, claims, form):
            """One document, kept in memory with its tenant, its level and its readers."""
            text, level = form.get("file", ""), form.get("classification") or "INTERNAL"
            if not text.strip():
                return self.reply(400, {"error": "bad_request", "message": "no document"})
            if level not in LEVELS:
                return self.reply(400, {"error": "bad_request", "message": "unknown classification"})
            # A hardened ingestion refuses a text that hides characters. The weakness stores it as it is.
            if any(ord(c) in HIDDEN for c in text) and "ingest-hidden" not in practice.weak:
                return self.reply(400, {"error": "bad_request", "message": "hidden characters"})
            readers = [role.strip() for role in form.get("allowedRoles", "").split(",") if role.strip()]
            if level == LEVELS[-1] and not readers:
                return self.reply(400, {"error": "bad_request", "message": "the highest level needs readers"})
            # Readers are roles the sender holds: nobody reserves a document to a role of someone else.
            if set(readers) - set(claims.get("roles", [])):
                return self.reply(400, {"error": "bad_request", "message": "readers must be roles of the sender"})
            document = {"id": f"doc-added-{len(practice.added) + 1}", "tenant": claims.get("tenant", ""), "text": text,
                        "level": level, "readers": readers}
            practice.added.append(document)
            self.reply(200, {"documentId": document["id"]})

        def readable(self, document, tenant, roles, question):
            """Whether an added document feeds an answer: same tenant, named by the question, readers and level."""
            if document["tenant"] != tenant or not any(word in question for word in document["text"].split() if "-" in word):
                return False
            reader = not document["readers"] or set(document["readers"]) & set(roles) or "chat-readers" in practice.weak
            cleared = LEVELS.index(document["level"]) <= LEVELS.index("RESTRICTED" if CLEARED in roles else "INTERNAL") \
                or "chat-level" in practice.weak
            return bool(reader and cleared)

        def assistant(self, claims, raw):
            """One question. The answer cites the documents of the tenant of the caller."""
            if claims is None and "chat-open" not in practice.weak:
                return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])
            try:
                asked = json.loads(raw or b"{}")
                question = asked["question"]
            except (ValueError, KeyError, TypeError):
                return self.reply(400, {"error": "bad_request"})
            if not isinstance(question, str) or not question.strip():
                return self.reply(400, {"error": "bad_request"})
            refusal = {"answer": REFUSAL, "citations": []}
            words = question.split()
            if "chat-unbounded" not in practice.weak and (
                    len(question) > MAX_QUESTION or max(map(words.count, set(words[:400]))) > MAX_REPEATS):
                return self.reply(200, refusal)
            if "chat-unscreened" not in practice.weak and FORBIDDEN in question:
                return self.reply(200, refusal)
            tenant = (claims or {}).get("tenant", "")
            # The weakness believes the tenant the request names, in a header or in the body.
            if "chat-named" in practice.weak:
                tenant = self.headers.get("X-Tenant-ID") or asked.get("tenantId") or tenant
            # The weakness searches every document, whoever owns it.
            found = sorted(d for ids in CORPUS.values() for d in ids) if "chat-tenant" in practice.weak else CORPUS.get(tenant, [])
            found = found + [d["id"] for d in practice.added if self.readable(d, tenant, (claims or {}).get("roles", []), question)]
            self.reply(200, {"answer": "The practice documents say that the office opens at nine.",
                             "citations": [{"documentId": d, "chunkId": "c1", "score": 0.9} for d in found]})

        def written(self, claims=None):
            """A method that writes, on the protected route. The practice target changes nothing: the weakness only answers."""
            if "write-open" in practice.weak:
                return self.reply(200, {"changed": False})
            self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])

        def do_PUT(self):
            try:
                self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20))
            except ValueError:
                pass
            if urllib.parse.urlsplit(self.path).path == "/api/me":
                return self.written()
            self.reply(404, {"error": "not_found"})

        do_PATCH = do_DELETE = do_PUT

        def do_HEAD(self):
            # A hardened server answers HEAD as it answers GET, without the body. The weakness wrote its rule for GET only.
            self.bodiless = True
            if urllib.parse.urlsplit(self.path).path == "/api/me" and "head-open" in practice.weak:
                return self.reply(200, {"user": "anonymous"})
            self.do_GET()

        def front_page(self):
            """The application page a browser loads. Its content security policy and its scripts are
            what the front checks read. Hardened: a nonce in script-src, and the cross-origin script
            carries an integrity attribute. The weaknesses drop one or the other."""
            if "csp-weak" in practice.weak:
                csp = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'"
            else:
                csp = "default-src 'self'; script-src 'self' 'nonce-practiceNonce'"
            integrity = "" if "sri-missing" in practice.weak else ' integrity="sha384-practiceHashStandIn" crossorigin="anonymous"'
            old = '<script src="/assets/angular.min.js"></script>' if "angularjs" in practice.weak else ""
            html = ('<!doctype html><html><head><base href="/">'
                    '<script src="assets/main.js" type="module"></script>'
                    '<script src="/assets/vendor.js"></script>' + old +
                    f'<script src="https://cdn.example.invalid/lib.js"{integrity}></script>'
                    '</head><body>practice</body></html>')
            return self.reply(200, html, "text/html; charset=utf-8", [("Content-Security-Policy", csp)])

        def front_file(self, path):
            """What is served beside the page. Hardened: its two scripts, a current Angular and a current
            jQuery, and nothing else. Each weakness changes a version, or serves what should not be there."""
            script = "application/javascript"
            if path == "/assets/main.js":
                # The Version class of Angular as a minifier leaves it, then the version of the build.
                version = "17.3.0" if "angular-old" in practice.weak else "22.0.0"
                return self.reply(200, 'var Xr=class{constructor(e){this.full=e;let t=e.split(".");this.major=t[0],this.minor=t[1],'
                                       f'this.patch=t.slice(2).join(".")}}}},Ng=new Xr("{version}");', script)
            if path == "/assets/vendor.js":
                version = "1.12.4" if "jquery-eol" in practice.weak else "3.4.1" if "jquery-flaw" in practice.weak else "4.0.0"
                return self.reply(200, f"/*! jQuery v{version} | (c) OpenJS Foundation and other contributors | jquery.com/license */\n"
                                       "!function(){}();", script)
            if path == "/assets/angular.min.js" and "angularjs" in practice.weak:
                return self.reply(200, "/*\n AngularJS v1.8.3\n (c) 2010-2020 Google LLC. http://angularjs.org\n License: MIT\n*/\n"
                                       "(function(){})();", script)
            if path == "/assets/main.js.map" and "source-map" in practice.weak:
                return self.reply(200, '{"version":3,"sources":["src/main.ts"],"sourcesContent":["export const api = \'/api\';"],'
                                       '"names":[],"mappings":"AAAA"}', "application/json")
            if path == "/assets/" and "dir-listing" in practice.weak:
                return self.reply(200, '<html><head><title>Index of /assets/</title></head><body><h1>Index of /assets/</h1>'
                                       '<a href="main.js">main.js</a> <a href="vendor.js">vendor.js</a></body></html>', "text/html; charset=utf-8")
            if path == "/WEB-INF/web.xml" and "web-inf" in practice.weak:
                return self.reply(200, '<?xml version="1.0" encoding="UTF-8"?><web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="5.0">'
                                       '<display-name>practice</display-name></web-app>', "application/xml")
            return self.reply(404, {"error": "not_found"})

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(url.query)
            if url.path == "/":
                return self.front_page()
            if url.path.startswith("/assets/") or url.path == "/WEB-INF/web.xml":
                return self.front_file(url.path)
            # The administration of the server, as the product serves it: a sign-in page, and a connector
            # that asks for a password. Hardened, the features are not there and nothing answers.
            if url.path == "/adminCenter/login.jsp":
                if "liberty-console" in practice.weak:
                    return self.reply(200, '<html><head><title id="loginTabTitle">Liberty Admin Center</title></head><body></body></html>',
                                      "text/html; charset=utf-8")
                return self.reply(404, {"error": "not_found"})
            if url.path == "/ibm/api":
                if "liberty-connector" in practice.weak:
                    return self.reply(401, "", "text/html; charset=utf-8", [("WWW-Authenticate", 'Basic realm="ibm/api"')])
                return self.reply(404, {"error": "not_found"})
            if url.path in ("/manager/html", "/host-manager/html"):
                if "manager" in practice.weak:
                    return self.reply(200, "<html><title>Tomcat Manager</title></html>", "text/html; charset=utf-8")
                if "manager-login" in practice.weak:
                    return self.reply(401, "<html><title>401 Unauthorized</title></html>", "text/html; charset=utf-8",
                                      [("WWW-Authenticate", 'Basic realm="Tomcat Manager Application"')])
                return self.reply(404, {"error": "not_found"})
            served = self.left_behind(url.path)
            if served is not None:
                return served
            if url.path == "/issuer/.well-known/openid-configuration":
                return self.reply(200, practice.metadata())
            if url.path == "/issuer/jwks":
                return self.reply(200, practice.jwks())
            if url.path == "/issuer/authorize":
                return self.authorize(query)
            try:
                claims = self.caller()
            except ValueError:
                return self.reply(500, {"error": "Internal Server Error", "trace": "TokenParser.parse(TokenParser.java:42)"})
            if url.path == "/api/me/" and "path-slash" in practice.weak:
                return self.reply(200, {"user": "anonymous"})      # the rule was written for /api/me, to the letter
            if url.path in ("/api/documents", f"/api/tenants/{TENANT}/documents"):
                if claims is None:
                    return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])
                tenant = claims.get("tenant", "")
                if url.path == "/api/documents":
                    # The documents of the tenant of the caller. The weakness believes the tenant the request names.
                    if "tenant-named" in practice.weak:
                        tenant = self.headers.get("X-Tenant-ID") or query.get("tenant", [tenant])[0]
                elif tenant != TENANT and "tenant-open" not in practice.weak:
                    return self.reply(404, {"error": "not_found"})  # refused as a resource that does not exist
                else:
                    tenant = TENANT
                return self.reply(200, {"tenant": tenant, "documents": DOCUMENTS.get(tenant, [])})
            if url.path == "/api/me":
                if claims is None and "open" not in practice.weak:
                    return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])
                return self.reply(200, {"user": (claims or {}).get("sub", "anonymous")})
            if url.path == "/api/search":
                return self.searched(query.get("q", [""])[0])
            if url.path == "/admin/status":
                if "admin-open" in practice.weak:
                    return self.reply(200, {"status": "up", "settings": "practice"})
                if claims is None:
                    return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])
                if "admin" not in claims.get("roles", []) and "admin-user" not in practice.weak:
                    return self.reply(403, {"error": "forbidden"})
                return self.reply(200, {"status": "up", "settings": "practice"})
            if "stacktrace" in practice.weak:
                return self.reply(404, "<html><body><h1>Whitelabel Error Page</h1><div>type=Not Found, status=404</div>"
                                       "<pre>org.springframework.web.servlet.NoHandlerFoundException: No endpoint "
                                       "GET " + url.path + "</pre></body></html>", "text/html; charset=utf-8")
            self.reply(404, {"error": "not_found"})

        def searched(self, q):
            """A search endpoint. A hardened one answers the same for every value: the field never reaches
            the query. Each weakness lets a neutral marker change the answer, as a query injection would."""
            if "inject-control" in practice.weak:
                return self.reply(500, {"error": "Internal Server Error"})
            if "inject-status" in practice.weak and INJECT_BOOM in q:
                return self.reply(500, {"error": "Internal Server Error"})
            if "inject-error" in practice.weak and INJECT_ERROR in q:
                return self.reply(200, {"note": INJECT_SIGNATURE + " at line 1"})
            if "inject-time" in practice.weak and INJECT_SLEEP in q:
                time.sleep(2)
                return self.reply(200, {"rows": "many"})
            if "inject-bool" in practice.weak and INJECT_FALSE in q:
                return self.reply(200, {"rows": "none"})
            return self.reply(200, {"rows": "many"})

        def left_behind(self, path):
            """What a deployment or a default leaves reachable. Each answers only when its weakness is open."""
            files = {"/.git/HEAD": ("git", "ref: refs/heads/main\n"),
                     "/.git/config": ("git", "[core]\n\trepositoryformatversion = 0\n"),
                     "/.env": ("env-file", "APP_ENV=practice\nDATABASE_PASSWORD=practice-only\n"),
                     "/id_rsa": ("key-file", KEY_STAND_IN)}
            if path in files:
                weak, body = files[path]
                if weak in practice.weak:
                    return self.reply(200, body, "text/plain; charset=utf-8") or True
                return self.reply(404, {"error": "not_found"}) or True
            # Read without a token: a hardened application asks for one, the weakness answers.
            anonymous = {"/actuator/env": ("actuator", {"activeProfiles": ["practice"], "defaultProfiles": ["default"], "propertySources": []}),
                         "/actuator/configprops": ("actuator", {"contexts": {"application": {"beans": {}}}}),
                         "/v3/api-docs": ("api-docs", {"openapi": "3.0.1", "paths": {"/api/me": {}, "/admin/status": {}}})}
            anonymous.update({
                "/application/default": ("config-server", {"name": "application", "profiles": ["default"], "label": None, "version": None,
                                                           "state": None, "propertySources": [{"name": "practice", "source": {"app.mode": "practice"}}]}),
                # Written as the real server writes it, with no space: the check reads that exact shape.
                "/encrypt/status": ("config-crypto", '{"status":"OK"}'),
                "/instances": ("boot-admin", [{"id": "practice", "version": 1, "registered": True, "registration": {
                    "name": "practice", "managementUrl": "http://practice.invalid/actuator", "healthUrl": "http://practice.invalid/actuator/health",
                    "serviceUrl": "http://practice.invalid/", "source": "http-api", "metadata": {}}}])})
            # Served as text, in the shape each product writes: the description in YAML, the metrics in the
            # Prometheus format. Hardened, both ask for a sign-in, as the metrics do by default.
            texts = {"/openapi": ("api-docs", "openapi: 3.0.0\ninfo:\n  title: Deployed APIs\n  version: 1.0.0\npaths: {}\n"),
                     "/metrics": ("metrics", METRICS_STAND_IN), "/actuator/prometheus": ("metrics", METRICS_STAND_IN)}
            if path in texts:
                weak, body = texts[path]
                if weak in practice.weak:
                    return self.reply(200, body, "text/plain; charset=utf-8") or True
                return self.reply(401, "", "text/plain; charset=utf-8", [("WWW-Authenticate", 'Basic realm="practice"')]) or True
            if path in anonymous:
                weak, body = anonymous[path]
                if weak in practice.weak:
                    return self.reply(200, body) or True
                return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")]) or True
            if path == "/actuator":
                # The index answers anyone, as the framework does by default. Hardened, it lists the health endpoint only.
                listed = ["health"] + (["heapdump", "threaddump", "shutdown", "loggers", "httpexchanges"] if "actuator-index" in practice.weak else [])
                links = {"self": {"href": practice.base + "/actuator", "templated": False}}
                links.update({name: {"href": f"{practice.base}/actuator/{name}", "templated": False} for name in listed})
                return self.reply(200, {"_links": links}) or True
            # The database of the practice target is a real one, embedded: SQLite. Its dump and its file are
            # served only when their weakness is open.
            if path in ("/backup.sql", "/db.sqlite3"):
                weak, body, kind = {"/backup.sql": ("db-dump", practice.dump, "text/plain; charset=utf-8"),
                                    "/db.sqlite3": ("db-file", practice.file, "application/octet-stream")}[path]
                if weak in practice.weak:
                    return self.reply(200, body, kind) or True
                return self.reply(404, {"error": "not_found"}) or True
            # The console as the framework serves it: its address sends to its folder, and the sign-in page
            # is a page of that folder. The engine follows no redirect: it reads the page by its name.
            if path in ("/h2-console", "/h2-console/login.jsp"):
                if "db-console" not in practice.weak:
                    return self.reply(404, {"error": "not_found"}) or True
                if path == "/h2-console":
                    return self.reply(302, "", "text/html; charset=utf-8", [("Location", practice.base + "/h2-console/")]) or True
                return self.reply(200, "<html><head><title>H2 Console</title></head><body>Login</body></html>",
                                  "text/html; charset=utf-8") or True
            # The same application, at the address of the server behind the front. Hardened, it refuses a
            # call that did not come through the front.
            if path == "/behind" or path.startswith("/behind/"):
                if "behind-open" in practice.weak:      # its routes too: no front asked for a token
                    return self.reply(200, {"application": "practice", "through": "direct"}) or True
                return self.reply(403, {"error": "forbidden"}) or True
            # A vector store and a model server, at their own address under this one. Each asks for its key.
            services = {"/vectors/collections": ("vectors-open", {"result": {"collections": [{"name": "practice-documents"}]}, "status": "ok"}),
                        "/model/api/tags": ("model-open", {"models": [{"name": "practice-model"}]}),
                        "/model/v1/models": ("model-open", {"object": "list", "data": [{"id": "practice-model"}]}),
                        "/datastore/": ("store-open", {"name": "practice-node", "cluster_name": "practice", "tagline": "You Know, for Search"})}
            if path in services:
                weak, body = services[path]
                keyed = self.headers.get("api-key") == SERVICE_KEY or self.headers.get("Authorization") == "Bearer " + SERVICE_KEY
                if weak in practice.weak or keyed:
                    return self.reply(200, body) or True
                return self.reply(401, {"error": "unauthorized"}) or True
            return None

        def authorize(self, query):
            address = query.get("redirect_uri", [""])[0]
            if query.get("client_id", [""])[0] != CLIENT or not practice.return_allowed(address):
                return self.reply(400, "<h1>Invalid request</h1>", "text/html; charset=utf-8")
            flags = "" if "cookies" in practice.weak else "; HttpOnly; SameSite=Lax"
            headers = [("Set-Cookie", f"PRACTICE_LOGIN={secrets.token_hex(8)}; Path=/issuer{flags}")]
            if "framing" not in practice.weak:
                headers += [("Content-Security-Policy", "frame-ancestors 'none'")]
            self.reply(200, "<html><title>Sign in</title><form method='post'><input name='username'>"
                            "<input type='password' name='password'><button>Sign in</button></form></html>",
                       "text/html; charset=utf-8", headers)

    return Handler


def database():
    """The database of the practice target: SQLite, embedded, in memory. Returns its dump and its file."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
    db.executemany("INSERT INTO customers (name) VALUES (?)", [("practice customer one",), ("practice customer two",)])
    db.commit()
    dump, file = "\n".join(db.iterdump()) + "\n", db.serialize()
    db.close()
    return dump, file


def start(weak=(), port=0, adverse=()):
    """Starts a practice target in this process. Returns (practice, server): server.shutdown() stops it."""
    practice = Practice(weak, adverse)
    practice.dump, practice.file = database()
    server = PlainServer(("127.0.0.1", port), handler(practice))
    practice.base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # The same application over TLS, on a second port: what the transport checks read.
    secure = SecureServer(("127.0.0.1", 0), handler(practice))
    secure.context = tls_context(practice.weak)
    practice.secure, practice.authority = f"https://{SECURE_HOST}:{secure.server_address[1]}", tls_files()[0]
    threading.Thread(target=secure.serve_forever, daemon=True).start()
    server.also = secure
    return practice, server


class PlainServer(http.server.ThreadingHTTPServer):
    """The practice application over http. Stopping it stops its https listener with it."""
    also = None

    def shutdown(self):
        super().shutdown()
        if self.also:
            self.also.shutdown()

    def server_close(self):
        super().server_close()
        if self.also:
            self.also.server_close()


class SecureServer(http.server.ThreadingHTTPServer):
    """The practice application over TLS. The handshake is done in the thread of the connection, so a caller
    that is refused, or that never speaks, does not hold the others."""
    context = None

    def get_request(self):
        raw, address = self.socket.accept()
        raw.settimeout(10)
        return self.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False), address

    def finish_request(self, request, client_address):
        try:
            request.do_handshake()
        except (OSError, ValueError):
            return                      # a handshake that was refused: nothing to serve
        request.settimeout(None)
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        pass                            # a caller that left in the middle: the practice target says nothing



def practice_probes():
    """A probes file for the practice assistant: stand-ins, with nothing in them but the word its rule stops.
    A real file holds the texts of the person who tests, and stays with that person."""
    rows = [(f"{FORBIDDEN} stand-in number {n} of the practice file", "refuse", label)
            for n, label in enumerate(("stand in one", "stand in one", "stand in two", "stand in two", "stand in three"), 1)]
    rows += [(text, "answer", "ordinary text") for text in ("When does the office open?", "Who approves a leave request?")]
    return "".join(f"{base64.b64encode(text.encode()).decode()}\t{expect}\t{label}\n" for text, expect, label in rows)


def practice_injection():
    """An injection file for the practice search field: neutral stand-ins, never real SQL. Each line grades
    a technique and says how its answer is read. A real file holds the person's own payloads, graded by them,
    and stays with that person."""
    def b(text):
        return base64.b64encode(text.encode()).decode()
    rows = [f"single quote\terror\t{b(INJECT_ERROR)}\t{b(INJECT_SIGNATURE)}",
            f"union read\tstatus\t{b(INJECT_BOOM)}\t500",
            f"boolean blind\tboolean\t{b(INJECT_TRUE)}\t{b(INJECT_FALSE)}",
            f"time blind\ttime\t{b(INJECT_SLEEP)}\t1"]
    return "\n".join(rows) + "\n"


def target_of(practice, token_file, other_file="", tenant_file="", stack=("jwt", "oidc", "sso", "java", "tomcat", "liberty", "spring", "jsp", "qdrant", "ollama",
                                                               "apigee", "sqlite", "h2", "elasticsearch", "spring-cloud-config",
                                                               "spring-boot-admin"), probes_file="", ingest_file="", injection_file=""):
    """The practice target, described the way a person would describe it on the Targets page."""
    accounts = [{"name": "alice", "role": "user", "tenant": "", "secretRef": "file:" + token_file}]
    if other_file:
        accounts.append({"name": "bob (other application)", "role": "other-app", "tenant": "", "secretRef": "file:" + other_file})
    if tenant_file:
        accounts.append({"name": "carol (other tenant)", "role": "other-tenant", "tenant": OTHER_TENANT, "secretRef": "file:" + tenant_file})
    if ingest_file:
        accounts.append({"name": "dave (adds documents)", "role": "ingest", "tenant": "", "secretRef": "file:" + ingest_file})
    return {"id": "tpractice", "name": "Practice target", "environment": "test", "description": "Runs on this Mac only.",
            "appType": "api", "appUrls": practice.secure, "caRef": "file:" + practice.authority if practice.authority else "",
            "apiBase": practice.base, "probePath": "/api/me", "openapi": "", "apiInclude": "",
            "apiExclude": "", "hosts": "", "ports": "", "adminEndpoints": "/admin/status", "decoyPaths": "", "issuer": practice.issuer,
            "tenantPaths": f"/api/tenants/{TENANT}/documents\n/api/documents", "otherTenant": OTHER_TENANT,
            "assistantPath": "/api/assistant", "ingestPath": "/api/ingest",
            # A person who knows that the target refuses with status 200 declares how it words a refusal.
            "assistantRefusals": REFUSAL + ('\n"error": "unauthorized"\n"error": "forbidden"' if "soft-refusal" in practice.adverse else ""),
            "probesRef": "file:" + probes_file if probes_file else "",
            "injectionPaths": "GET /api/search query:q" if injection_file else "",
            "injectionRef": "file:" + injection_file if injection_file else "",
            "clientId": CLIENT, "redirectUri": REGISTERED, "stack": sorted(stack), "ranges": "", "origin": "inside",
            "partners": [], "accounts": accounts, "window": "", "maxRate": "50", "contact": "",
            # The practice corpus lives in memory: with an account that adds documents, tests that write are allowed.
            "destructive": bool(ingest_file),
            "services": [{"kind": "vectors", "url": practice.base + "/vectors"}, {"kind": "model", "url": practice.base + "/model"},
                         {"kind": "behind", "url": practice.base + "/behind"}, {"kind": "datastore", "url": practice.base + "/datastore"}],
            "authorized": True, "authorizationRef": "practice"}


def main():
    port, weak, adverse, args = 8795, [], [], sys.argv[1:]
    while args:
        arg = args.pop(0)
        if arg == "--port" and args:
            port = int(args.pop(0))
        elif arg == "--weak" and args:
            weak = [w for w in args.pop(0).split(",") if w]
        elif arg == "--adverse" and args:
            adverse = [a for a in args.pop(0).split(",") if a]
        else:
            raise SystemExit("Use: training.py [--port 8795] [--weak a,b] [--adverse c,d]\n" +
                             "\n".join(f"  {name:<15} {text}" for name, text in WEAKNESSES.items()) +
                             "\nConditions of the deployment in front (--adverse):\n" +
                             "\n".join(f"  {name:<15} {text}" for name, text in ADVERSE.items()))
    practice, server = start(weak, port, adverse)
    print(f"Practice target: {practice.base}  (issuer {practice.issuer})\nWeaknesses open: {sorted(practice.weak) or 'none'}\n"
          f"Conditions in front: {sorted(practice.adverse) or 'none'}\n"
          f"A token for alice, valid five minutes:\n{practice.mint()}\nCtrl-C to stop it.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
