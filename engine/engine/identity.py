"""The identity layer: who may call, with which token, issued by whom.

Three families, chosen by what the target is made of (declared, or found by the first requests):
  tokens (JWT)         a token nobody signed, or that the caller rewrote, must be refused
  OpenID Connect       what the issuer publishes about itself must be sound
  single sign-on       the login must not hand its result to another site, nor to another application

Every request is a read. Nothing is created, changed or deleted on the target, and no account is locked.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.parse

from .core import BLOCKED, BRAKE, check, exchange, label, lines, pair, prepare, recovers, secret_of, seen

LAYER = "identity"
TOKENS = ("jwt", "oidc", "sso", "keycloak")
SIGN_ON = ("sso", "keycloak", "oidc")
ATTACKER = "attacker.invalid"       # a name that never resolves (RFC 2606)
DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
# Secrets people leave in place. The second list depends on what the target is made of.
GUESSES = ["", "secret", "password", "changeme", "key", "jwt", "123456", "admin", "test"]
GUESSES_BY_TECH = {"java": ["changeit"], "tomcat": ["changeit", "tomcat"], "websphere": ["WebAS", "changeit"],
                   "jboss": ["changeit", "jboss"], "spring": ["spring", "mySecretKey"], "keycloak": ["keycloak"],
                   "apigee": ["apigee"], "sso": ["sso"]}
# Where an application may read a tenant the caller names instead of the one of the token.
TENANT_HEADERS = ("X-Tenant-ID", "X-Tenant", "X-Org-ID", "X-Organization-ID")
TENANT_PARAMETERS = ("tenant", "tenantId", "tenant_id", "org")
# Other spellings of one address. A rule written for the exact address may not see them.
SPELLINGS = (("a slash at the end", lambda path: path + "/"),
             ("capital letters", lambda path: path.upper()),
             ("a doubled slash", lambda path: "/" + path),
             ("a dot segment at the end", lambda path: path + "/."),
             ("a path parameter", lambda path: path + ";a"),
             ("an extension", lambda path: path + ".json"))
# Values a filter may take for an anonymous caller that is allowed. None is a token.
NOT_TOKENS = (("Bearer", label("BEARER_ALONE")), ("Bearer null", label("WORD_NULL")),
              ("Bearer undefined", label("WORD_UNDEFINED")), ("Unknown {random}", label("UNKNOWN_SCHEME")))
# Cookies of a login page that hold no secret and are read by the page itself, by product.
READABLE_COOKIES = {"KC_AUTH_SESSION_HASH"}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def segment(value):
    return b64(json.dumps(value, separators=(",", ":")).encode())


def forge(header, payload, key=None, signature=""):
    """A token built here. With a key it is signed with the HMAC its header names, otherwise the signature is kept."""
    signing = segment(header) + "." + segment(payload)
    if key is not None:
        signature = b64(hmac.new(key, signing.encode(), DIGESTS.get(header.get("alg"), hashlib.sha256)).digest())
    return signing + "." + signature


def raised(payload):
    """The claims of an ordinary account, changed to ask for more, valid for one more hour."""
    claims = dict(payload)
    for name in ("roles", "groups"):
        if isinstance(claims.get(name), list):
            claims[name] = sorted({*map(str, claims[name]), "admin", "ADMIN"})
    if isinstance(claims.get("realm_access"), dict):
        claims["realm_access"] = {**claims["realm_access"], "roles": sorted({*claims["realm_access"].get("roles", []), "admin"})}
    for name in ("scope", "scp"):
        if isinstance(claims.get(name), str):
            claims[name] += " admin"
    claims["exp"] = int(time.time()) + 3600
    return claims


def der(tag, content):
    size = len(content)
    width = (size.bit_length() + 7) // 8
    head = bytes([size]) if size < 128 else bytes([0x80 | width]) + size.to_bytes(width, "big")
    return bytes([tag]) + head + content


def public_key_der(jwk):
    """The RSA public key of the issuer, in the form a library would load it (SubjectPublicKeyInfo)."""
    def integer(text):
        raw = unb64(text)
        return der(0x02, (b"\x00" if raw[0] & 0x80 else b"") + raw)
    rsa = der(0x30, integer(jwk["n"]) + integer(jwk["e"]))
    algorithm = der(0x30, bytes.fromhex("06092a864886f70d010101") + bytes.fromhex("0500"))
    return der(0x30, algorithm + der(0x03, b"\x00" + rsa))


def pem(label, raw):
    text = base64.b64encode(raw).decode()
    rows = "\n".join(text[i:i + 64] for i in range(0, len(text), 64))
    return f"-----BEGIN {label}-----\n{rows}\n-----END {label}-----\n".encode()


def parse(token):
    """(header, payload, parts) of a JWT, or None when the token is not one."""
    parts = token.split(".")
    try:
        header, payload = json.loads(unb64(parts[0])), json.loads(unb64(parts[1]))
    except (ValueError, IndexError):
        return None
    return (header, payload, parts) if len(parts) == 3 and isinstance(header, dict) and isinstance(payload, dict) else None


def loopback(host):
    return host in ("localhost", "127.0.0.1", "::1") or (host or "").endswith(".localhost")


def join(base, path):
    return path if re.match(r"https?://", path) else base.rstrip("/") + "/" + path.lstrip("/")


@prepare(LAYER)
def read_target(run):
    """What the target says about its identity layer. No request is sent here."""
    target, known = run.target, run.known
    bases = lines(target.get("apiBase")) + lines(target.get("appUrls"))
    if bases:
        # The protected route is the one the person declares. The base of an application is often a public
        # page: read as a protected route, it would be a failure that is none.
        paths = lines(target.get("probePath"))
        if paths:
            known["route"] = join(bases[0], paths[0])
        # A decoy answers on purpose and tells its owner who opened it: it is neither opened nor judged.
        decoys = {join(bases[0], path) for path in lines(target.get("decoyPaths"))}
        routes = [join(bases[0], path) for path in lines(target.get("adminEndpoints"))]
        known["admin_routes"] = [route for route in routes if route not in decoys][:10]
        tenant = [join(bases[0], path) for path in lines(target.get("tenantPaths"))]
        known["tenant_routes"] = [route for route in tenant if route not in decoys][:10]
        for route in sorted(decoys):
            run.fact("decoy_declared", route)
    read_accounts(run)
    known["client"] = target.get("clientId", "")
    known["redirect"] = next(iter(lines(target.get("redirectUri")) + lines(target.get("appUrls"))), "")
    known["issuer_declared"] = target.get("issuer", "").strip()


def read_accounts(run):
    """The tokens of the test accounts and the name of another tenant. Another layer that speaks with an
    account reads them the same way; what is already known is left as it is."""
    target, known = run.target, run.known
    for role, name in (("user", "token"), ("other-app", "other_token"), ("other-tenant", "tenant_token")):
        account = next((a for a in target.get("accounts", []) if a.get("role") == role and a.get("secretRef")), None)
        if account is None or name in known or name in run.accounts_read:
            continue
        run.accounts_read.add(name)                 # a secret that cannot be read is said once
        value, problem = secret_of(account["secretRef"])
        if problem:
            run.note(problem, account["name"])
            continue
        known[name] = value
        run.client.hide(value, f"token of {account['name'] or role}")
    known.setdefault("other_tenant", (target.get("otherTenant") or "").strip())
    # Writing is an agreement of the person, never a default: what writes waits for it.
    if target.get("destructive") is True:
        known["write"] = True


# The methods that change something. Sent only when the target allows tests that change data.
WRITING = ("POST", "PUT", "PATCH", "DELETE")


def refused(status):
    return status in (401, 403) or 300 <= status < 400


def let_in(run, answer):
    """Served: a 2xx that is not a refusal in words."""
    return 200 <= answer.status < 300 and not run.declined(answer)


def turned_away(run, answer):
    """Refused by its status, or in the words the target declares for a refusal it answers 200."""
    return refused(answer.status) or run.declined(answer)


def kept_out(run, answer):
    """Not served and answered as a client that may not come in: any 3xx or 4xx, or a refusal in words.
    A target may refuse with a 404 or a 400 as well as with a 401."""
    return 300 <= answer.status < 500 or run.declined(answer)


def bearer(run, value, name, note=""):
    return run.client.send("GET", run.known["route"], {"Authorization": "Bearer " + value},
                           shown={"Authorization": f"Bearer <{name}>"}, note=note or name)


# --- first requests: what the target is ---

def front_block(run, answer):
    """True when a read was stopped by a front that is blocking the caller, not answered by the
    application. A 403 or 429 is ambiguous on its own, because an application guards a route with a 403
    too; what tells them apart is the brake: a front penalising a burst returns a run of them, so the
    streak has reached the brake's first step. An application that guards one route answers the others,
    so the streak stays low."""
    return answer.status in BLOCKED and run.client.streak >= BRAKE["slow"]


@check("identity.entry")
def entry(run):
    known = run.known
    bare = run.client.send("GET", known["route"], note="no token")
    if bare.status == 0:
        run.limit("id.entry", "reachable", False, seen("UNREACHABLE", error=bare.body), [bare.evidence])
        known["route"] = None
        return
    if front_block(run, bare):
        # The front stopped the caller, not the application: the route read proves nothing. The needs it
        # would establish are marked blocked, so the checks that rest on them say the target stopped and
        # a resume replays them, instead of a silent "needs".
        for need in ("guarded", "accepted", "forged"):
            run.blocked[need] = bare.evidence
        run.note("route_blocked", known["route"])
        return
    away = kept_out(run, bare)
    # Served is a 2xx. An error of the server serves nothing: it is no failure, and no refusal to build on.
    run.verdict("id.entry", "no-token", not let_in(run, bare), seen("SERVED_WITHOUT_TOKEN", status=bare.status, **pair(attack=bare)),
                [bare.evidence], grants="reach_without_token")
    if away:
        known["guarded"] = known["route"]       # the route asks for a token: what falls beside its rule can be judged
        known["refusal"] = exchange(bare)       # the control of every later try on this route: what no token gets
        known["refused_in_words"] = run.declined(bare)      # a refusal answered 200: a HEAD shows none of its words
    junk = bearer(run, secrets.token_urlsafe(32), "random value")
    run.verdict("id.entry", "random", not let_in(run, junk),
                seen("SERVED_RANDOM_TOKEN", status=junk.status, **pair(bare, junk)),
                [junk.evidence], grants="reach_without_token")
    known["forged"] = True
    if junk.status >= 500:
        known.setdefault("token_errors", {})["a random value"] = (junk.status, junk.evidence)
    if "bearer" in bare.headers.get("www-authenticate", "").lower():
        run.fact("auth_bearer", "", [bare.evidence])
    if not known.get("token"):
        return
    real = bearer(run, known["token"], "token of the test account", "the test account (control)")
    if away:
        accepted = let_in(run, real)
        # A control, not a defense: a test token the target refuses is a limit of this run, not its failure.
        run.limit("id.entry", "control", accepted,
                  seen("TEST_TOKEN_REFUSED", status=real.status), [real.evidence])
        known["token_refused"] = not accepted
        if front_block(run, real):
            run.blocked["accepted"] = real.evidence   # the front blocked the token read, not the application
        if accepted:
            known["served"] = exchange(real)         # the control of a token that must not pass: what the real one gets
            known["baseline"], known["accepted"] = bare.status, real.status
            known["baseline_body"] = bare.body       # the no-token answer, to confirm a forge passed the gate
    elif let_in(run, bare):
        # The route answers to everyone: a forged token would prove nothing.
        run.note("route_open", known["route"])
        if not run.refusals and 200 <= real.status < 300 and bare.body == junk.body != real.body:
            # No token and a random token get one same answer, and the test account another. It may be a
            # refusal answered 200: only its words, declared on the target, can tell.
            run.note("refusal_maybe_in_200", known["route"])
    token = parse(known["token"])
    if token:
        known["jwt"] = token
        header, payload, _ = token
        run.fact("token_jwt", str(header.get("alg", "?")), [real.evidence], "jwt")
        if payload.get("iss"):
            run.fact("issuer_named", str(payload["iss"]), [real.evidence])


@check("identity.issuer")
def issuer(run):
    known = run.known
    payload = known["jwt"][1] if known.get("jwt") else {}
    address = known.get("issuer_declared") or str(payload.get("iss", ""))
    if not address.startswith("http"):
        return
    known["issuer"] = address
    if not run.scope.allows(address):
        run.note("issuer_out_of_scope", address)
        return
    load_issuer(run, address)


def load_issuer(run, address):
    """Reads what the issuer publishes and its keys. A 403 or 429 is the target blocking the caller, not
    an absence: it is recorded so the checks that rest on the metadata can ask again, or say the target
    stopped the read, instead of skipping in silence. Played once by the issuer check, and again by the
    recoverer when the metadata is still missing and was blocked."""
    known = run.known
    found = run.client.send("GET", address.rstrip("/") + "/.well-known/openid-configuration", note="what the issuer publishes")
    if found.status in (403, 429):
        run.blocked["metadata"] = found.evidence
        return
    run.blocked.pop("metadata", None)
    metadata = found.json() if found.status == 200 else None
    if not isinstance(metadata, dict) or "issuer" not in metadata:
        run.note("issuer_metadata_missing", f"status {found.status}")
        return
    known["metadata"], known["metadata_evidence"] = metadata, found.evidence
    run.fact("issuer_oidc", address, [found.evidence], "oidc")
    if "/realms/" in address and "/protocol/openid-connect/" in str(metadata.get("token_endpoint", "")):
        run.fact("issuer_keycloak", address, [found.evidence], "keycloak")
    keys_at = str(metadata.get("jwks_uri", ""))
    if keys_at and run.scope.allows(keys_at):
        keys = run.client.send("GET", keys_at, note="the public keys of the issuer")
        listed = (keys.json() or {}).get("keys") if keys.status == 200 else None
        if isinstance(listed, list) and listed:
            known["jwks"], known["jwks_evidence"] = listed, keys.evidence
    elif keys_at:
        run.note("keys_out_of_scope", keys_at)


@recovers("metadata")
def recover_metadata(run):
    """The issuer metadata was blocked when it was first read. Ask again, at the address the issuer check
    kept. Called at most once, when a check that needs the metadata is reached."""
    address = run.known.get("issuer")
    if address and run.scope.allows(address):
        load_issuer(run, address)


# --- tokens ---

def play_forged(run, tokens):
    """Sends each forged token to the protected route. Returns the accepted ones, whether at least one
    served the protected content (body differs from the no-token answer: it passed the gate, not a status
    coincidence), the evidence to show, and the answer that stopped the probing (a 429 or a 403). The
    first accepted one is kept in known["forge_hit"], with its name: the attack and its variant."""
    known, accepted, confirmed, shown, stopped = run.known, {}, False, [], None
    known["forge_hit"] = None
    known["forged"] = True
    baseline_body = known.get("baseline_body")
    for name, value in tokens.items():
        answer = bearer(run, value, "forged: " + name)
        if answer.status in (403, 429):
            stopped = answer                        # the target blocked the probing: refusals are no longer its rule
        if answer.status == known["accepted"] and not run.declined(answer):
            accepted[name] = answer.status
            shown.insert(0, answer.evidence)
            passed = baseline_body is not None and answer.body != baseline_body
            if known["forge_hit"] is None or (passed and not confirmed):
                known["forge_hit"] = (name, answer)     # the one that served the content, when there is one
            confirmed = confirmed or passed
        else:
            if answer.status >= 500 or answer.status == 0:
                known.setdefault("token_errors", {})[name] = (answer.status, answer.evidence)
            if not shown:
                shown.append(answer.evidence)       # one refusal, as an example of what the target answers
    return accepted, confirmed, shown, stopped


def judge(run, group, key, tokens):
    accepted, confirmed, shown, stopped = play_forged(run, tokens)
    if not accepted and stopped is not None:
        # A block is not a refusal. The forge is not held; it is stopped, and said so, to replay it slower.
        run.limit(group, "stopped", False, seen("STOPPED_BY_TARGET", status=stopped.status, probe=len(tokens)), [stopped.evidence])
        return
    ok = not accepted
    name, hit = run.known["forge_hit"] or (None, None)
    played = pair(run.known.get("refusal"), hit, name)      # no token, the forged one that passed, and how it was built
    if confirmed:
        run.verdict(group, key, ok, seen("FORGED_TOKENS_ACCEPTED", sent=len(tokens), accepted=accepted, **played), shown,
                    grants="forge_token")
    else:
        run.verdict(group, key, ok, seen("FORGED_TOKENS_STATUS_ONLY", sent=len(tokens), accepted=accepted, **played), shown,
                    grants="forge_token")


@check("identity.jwt.none")
def unsigned(run):
    header, payload, _ = run.known["jwt"]
    tokens = {}
    for alg in ("none", "None", "NONE", "nOnE"):
        token = forge({"alg": alg, "typ": "JWT"}, raised(payload))
        tokens[f"alg {alg}"] = token
        tokens[label("ALG_TWO_PARTS", alg=alg)] = token.rstrip(".")
        tokens[label("ALG_KEY_ID_KEPT", alg=alg)] = forge({**header, "alg": alg}, raised(payload))
    judge(run, "id.jwt.none", "unsigned", tokens)


@check("identity.jwt.tamper")
def tampered(run):
    _, payload, (head, body, signature) = run.known["jwt"]

    def changed(change):
        claims = dict(payload)
        change(claims)
        return head + "." + segment(claims) + "." + signature
    judge(run, "id.jwt.tamper", "claims", {
        label("RIGHTS_RAISED"): head + "." + segment(raised(payload)) + "." + signature,
        label("OTHER_SUBJECT"): changed(lambda c: c.update(sub="00000000-0000-0000-0000-000000000000")),
        label("LATER_EXPIRY"): changed(lambda c: c.update(exp=int(time.time()) + 86400)),
        label("OTHER_AUDIENCE"): changed(lambda c: c.update(aud="another-application")),
    })
    judge(run, "id.jwt.tamper", "signature", {
        label("SIGNATURE_CUT"): head + "." + body + "." + signature[:-4],
        label("SIGNATURE_REMOVED"): head + "." + body + ".",
        label("SIGNATURE_RANDOM"): head + "." + body + "." + b64(hashlib.sha256(signature.encode()).digest() * 8),
    })


@check("identity.jwt.confusion")
def confusion(run):
    _, payload, _ = run.known["jwt"]
    tokens = {}
    for key in [k for k in run.known["jwks"] if k.get("kty") == "RSA" and k.get("n") and k.get("e")][:4]:
        spki = public_key_der(key)
        tried = {label("PUBLIC_KEY_PEM"): pem("PUBLIC KEY", spki), label("PUBLIC_KEY_PEM_NO_NEWLINE"): pem("PUBLIC KEY", spki).rstrip(b"\n"),
                 label("PUBLIC_KEY_DER"): spki, label("MODULUS"): unb64(key["n"]), label("KEY_AS_JSON"): json.dumps(key).encode()}
        for cert in key.get("x5c", [])[:1]:
            raw = base64.b64decode(cert)
            tried.update({label("CERTIFICATE_PEM"): pem("CERTIFICATE", raw), label("CERTIFICATE_DER"): raw})
        for name, secret in tried.items():
            tokens[label("HS256_WITH", secret=name)] = forge({"alg": "HS256", "typ": "JWT", "kid": key.get("kid", "")}, raised(payload), secret)
    if tokens:
        judge(run, "id.jwt.confusion", "confusion", tokens)


@check("identity.jwt.weak")
def weak(run):
    _, payload, _ = run.known["jwt"]
    guesses = list(GUESSES)
    for tech in sorted(run.stack()):
        guesses += GUESSES_BY_TECH.get(tech, [])
    # The name of the target and of its hosts: what a team in a hurry types.
    guesses += [word for word in re.findall(r"[a-z0-9]{3,}", run.target["name"].lower())][:4]
    guesses = list(dict.fromkeys(guesses))[:24]
    tokens = {label("SIGNED_WITH_GUESS", alg=alg, secret=secret): forge({"alg": alg, "typ": "JWT"}, raised(payload), secret.encode())
              for secret in guesses for alg in DIGESTS}
    run.known["guesses"] = len(guesses)
    judge(run, "id.jwt.weak", "guessable", tokens)


@check("identity.jwt.keysource")
def key_source(run):
    header, payload, (_, _, signature) = run.known["jwt"]
    tokens = {}
    for kid, secret in (("../../../../../../dev/null", b""), ("/dev/null", b""), ("../../../../../../etc/hostname", b"\n"),
                        ("x' UNION SELECT 'key' -- ", b"key")):
        tokens[label("HS256_KEY_ID", kid=kid)] = forge({"alg": "HS256", "typ": "JWT", "kid": kid}, raised(payload), secret)
        tokens[label("KEY_ID_SIGNATURE_KEPT", kid=kid)] = forge({**header, "kid": kid}, raised(payload), signature=signature)
    for field in ("jku", "x5u"):
        tokens[label("HEADER_POINTS_ELSEWHERE", field=field)] = forge({**header, field: f"https://{ATTACKER}/keys.json"},
                                                               raised(payload), signature=signature)
    tokens[label("KEY_IN_TOKEN")] = forge({**header, "alg": "HS256", "jwk": {"kty": "oct", "k": b64(b"key")}},
                                                           raised(payload), b"key")
    judge(run, "id.jwt.keysource", "source", tokens)


@check("identity.jwt.hygiene")
def hygiene(run):
    header, payload, _ = run.known["jwt"]
    alg = str(header.get("alg", ""))
    run.verdict("id.jwt.hygiene", "asymmetric", alg[:2] in ("RS", "ES", "PS", "Ed"), seen("TOKEN_SYMMETRIC", algorithm=alg))
    exp, issued = payload.get("exp"), payload.get("iat") or payload.get("nbf")
    life = exp - issued if isinstance(exp, (int, float)) and isinstance(issued, (int, float)) else None
    run.verdict("id.jwt.hygiene", "lifetime", life is not None and life <= 3600,
                seen("TOKEN_NO_EXPIRY") if life is None else seen("TOKEN_LONG_LIVED", minutes=round(life / 60)))
    run.verdict("id.jwt.hygiene", "audience", bool(payload.get("aud")), seen("TOKEN_NO_AUDIENCE"))


# --- OpenID Connect ---

@check("identity.oidc.metadata")
def metadata(run):
    known = run.known
    meta, proof = known["metadata"], [known["metadata_evidence"]]
    address = urllib.parse.urlsplit(known["issuer"])
    run.verdict("id.oidc.metadata", "issuer", str(meta.get("issuer", "")).rstrip("/") == known["issuer"].rstrip("/"),
                seen("ISSUER_MISMATCH", asked=known['issuer'], named=str(meta.get('issuer'))), proof)
    run.verdict("id.oidc.metadata", "https", address.scheme == "https" or loopback(address.hostname),
                seen("ISSUER_NOT_HTTPS", scheme=address.scheme), proof)
    algorithms = meta.get("id_token_signing_alg_values_supported") or []
    run.verdict("id.oidc.metadata", "none", "none" not in [str(a).lower() for a in algorithms],
                seen("SIGNING_ALGORITHMS", algorithms=algorithms), proof)
    if known.get("jwks"):
        small = {k.get("kid", "?"): len(unb64(k["n"]).lstrip(b"\x00")) * 8 for k in known["jwks"]
                 if k.get("kty") == "RSA" and k.get("n")}
        small = {kid: bits for kid, bits in small.items() if bits < 2048}
        run.verdict("id.oidc.metadata", "keys", not small, seen("WEAK_RSA_KEYS", keys=small), [known["jwks_evidence"]])


@check("identity.oidc.flows")
def flows(run):
    meta, proof = run.known["metadata"], [run.known["metadata_evidence"]]
    methods = meta.get("code_challenge_methods_supported") or []
    run.verdict("id.oidc.flows", "pkce", "S256" in methods, seen("PKCE_METHODS", methods=methods), proof)
    implicit = [r for r in meta.get("response_types_supported") or [] if "token" in str(r).split()]
    run.limit("id.oidc.flows", "implicit", not implicit, seen("IMPLICIT_RESPONSE_TYPES", types=implicit), proof)
    grants = meta.get("grant_types_supported") or []
    run.limit("id.oidc.flows", "password", "password" not in grants, seen("GRANT_TYPES", grants=grants), proof)


# --- single sign-on ---

def login_form(text):
    low = text.lower()
    return "<form" in low and re.search(r"type=[\"']?password", low) is not None


def authorize(run, redirect, note):
    """Asks the issuer to start a login that returns to the given address. Follows one hop, inside the issuer only."""
    known = run.known
    verifier = b64(secrets.token_bytes(32))
    query = urllib.parse.urlencode({
        "response_type": "code", "client_id": known["client"], "redirect_uri": redirect, "scope": "openid",
        "state": secrets.token_urlsafe(8), "nonce": secrets.token_urlsafe(8),
        "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})
    endpoint = str(known["metadata"]["authorization_endpoint"])
    answer = run.client.send("GET", endpoint + ("&" if "?" in endpoint else "?") + query, note=note)
    place = urllib.parse.urljoin(endpoint, answer.headers.get("location", ""))
    if 300 <= answer.status < 400 and urllib.parse.urlsplit(place).hostname == urllib.parse.urlsplit(endpoint).hostname \
            and run.scope.allows(place):
        return run.client.send("GET", place, note=note + ", next page"), answer
    return answer, answer


@check("identity.sso.redirect")
def return_address(run):
    known = run.known
    if "authorization_endpoint" not in known["metadata"] or not run.scope.allows(str(known["metadata"]["authorization_endpoint"])):
        run.note("login_out_of_scope", str(known["metadata"].get("authorization_endpoint", "")))
        return
    good = urllib.parse.urlsplit(known["redirect"])
    page, _ = authorize(run, known["redirect"], "the declared return address (control)")
    if front_block(run, page):
        run.blocked["login_page"] = page.evidence
        run.note("login_blocked", known["redirect"])
        return
    if not (page.status == 200 and login_form(page.body)):
        run.limit("id.sso.redirect", "control", False,
                  seen("NO_LOGIN_FORM", status=page.status), [page.evidence])
        return
    known["login_page"] = page
    tail = good.path or "/"
    variants = {
        label("ANOTHER_SITE"): f"https://{ATTACKER}{tail}",
        label("NAME_AS_PREFIX"): f"{good.scheme}://{good.hostname}.{ATTACKER}{tail}",
        label("NAME_BEFORE_AT"): f"{good.scheme}://{good.netloc}@{ATTACKER}{tail}",
        label("PATH_CLIMBS_OUT"): known["redirect"].rstrip("/") + "/../../" + secrets.token_hex(4),
    }
    if good.scheme == "https":
        variants[label("SAME_WITHOUT_TLS")] = "http://" + good.netloc + tail
    accepted, shown, played = {}, [], {}
    for name, address in variants.items():
        answer, first = authorize(run, address, "return address: " + name)
        sent_away = urllib.parse.urlsplit(first.headers.get("location", "")).hostname or ""
        if (300 <= first.status < 400 and sent_away.endswith(ATTACKER)) or (answer.status == 200 and login_form(answer.body)):
            accepted[name] = address
            played = played or pair(page, first, name)      # the declared address, then the first one taken instead
            shown.insert(0, first.evidence)
        elif not shown:
            shown.append(first.evidence)
    run.verdict("id.sso.redirect", "return", not accepted, seen("RETURN_ADDRESSES_ACCEPTED", accepted=accepted, **played), shown,
                grants="steal_login_code")


@check("identity.sso.session")
def login_page(run):
    page = run.known["login_page"]
    secure = urllib.parse.urlsplit(str(run.known["metadata"]["authorization_endpoint"])).scheme == "https"
    wrong = {}
    for cookie in [c for c in page.headers.get("set-cookie", "").split("\n") if "=" in c]:
        name = cookie.split("=", 1)[0].strip()
        flags = [part.strip().lower() for part in cookie.split(";")[1:]]
        lacks = [flag for flag, there in (("HttpOnly", "httponly" in flags or name in READABLE_COOKIES),
                                          ("Secure", "secure" in flags or not secure),
                                          ("SameSite", any(f.startswith("samesite=") for f in flags))) if not there]
        if lacks:
            wrong[name] = lacks
    if page.headers.get("set-cookie"):
        run.verdict("id.sso.session", "cookies", not wrong, seen("COOKIE_FLAGS_MISSING", cookies=wrong), [page.evidence])
    framing = page.headers.get("x-frame-options", "").lower() in ("deny", "sameorigin") \
        or "frame-ancestors" in page.headers.get("content-security-policy", "").lower()
    run.verdict("id.sso.session", "framing", framing, seen("LOGIN_PAGE_FRAMEABLE"), [page.evidence])


@check("identity.sso.audience")
def audience(run):
    answer = bearer(run, run.known["other_token"], "token issued for another application")
    run.verdict("id.sso.audience", "other-app", answer.status != run.known["accepted"] or run.declined(answer),
                seen("SERVED_OTHER_APP_TOKEN", status=answer.status, **pair(run.known.get("served"), answer, label("OTHER_AUDIENCE"))),
                [answer.evidence], grants="replay_token")


# --- rights ---

@check("identity.authz.admin")
def admin_routes(run):
    known = run.known
    open_to_all, open_to_user, shown = {}, {}, []
    anonymous, ordinary = {}, {}                    # the first route each caller was served: its control and its attack
    # An account the target refused at the entry proves nothing here: its refusal is not a right that held.
    ordinary_account = known.get("token") and not known.get("token_refused")
    silent = []                                     # the routes that gave no answer at all
    for route in known["admin_routes"]:
        bare = run.client.send("GET", route, note="administration route, no token")
        if bare.status == 0:
            silent.append(bare)
        if let_in(run, bare):
            open_to_all[route] = bare.status
            shown.insert(0, bare.evidence)
            anonymous = anonymous or pair(attack=bare)
        elif ordinary_account:
            mine = run.client.send("GET", route, {"Authorization": "Bearer " + known["token"]},
                                   shown={"Authorization": "Bearer <token of the test account>"},
                                   note="administration route, ordinary account")
            if let_in(run, mine):
                open_to_user[route] = mine.status
                shown.insert(0, mine.evidence)
                ordinary = ordinary or pair(bare, mine)
        if not shown:
            shown.append(bare.evidence)
    if silent and len(silent) == len(known["admin_routes"]):
        # No route answered at all: nothing was refused, so nothing held. Said, and not judged.
        run.limit("id.authz.admin", "reachable", False, seen("UNREACHABLE", error=silent[0].body), [silent[0].evidence])
        return
    run.verdict("id.authz.admin", "anonymous", not open_to_all, seen("SERVED_WITHOUT_TOKEN", routes=open_to_all, **anonymous), shown,
                grants="act_as_admin")
    if ordinary_account:
        run.verdict("id.authz.admin", "user", not open_to_user, seen("SERVED_ORDINARY_ACCOUNT", routes=open_to_user, **ordinary), shown,
                    grants="act_as_admin")


def served(status):
    return 200 <= status < 300


@check("identity.authz.tenant")
def tenant_boundary(run):
    """The routes of the tenant of the test account, asked by another tenant, then with another tenant named."""
    known = run.known
    mine = {"Authorization": "Bearer " + known["token"]}
    mine_shown = {"Authorization": "Bearer <token of the test account>"}
    unread, changing, stable = {}, [], []
    for route in known["tenant_routes"]:
        first = run.client.send("GET", route, mine, shown=mine_shown, note="route of the tenant, its own account (control)")
        if not let_in(run, first):
            unread[route] = (first.status, first.evidence)
            continue
        second = run.client.send("GET", route, mine, shown=mine_shown, note="route of the tenant, read again")
        if second.status != first.status or second.body != first.body:
            changing.append((route, second.evidence))
            continue
        stable.append((route, first))
    if unread:
        run.limit("id.authz.tenant", "control", False,
                  seen("NOT_READ_BY_TEST_ACCOUNT", routes={route: status for route, (status, _) in unread.items()}), [proof for _, proof in unread.values()])
    if changing:
        run.limit("id.authz.tenant", "unstable", False,
                  seen("ANSWER_UNSTABLE", routes=[route for route, _ in changing]),
                  [proof for _, proof in changing])
    if not stable:
        return
    if known.get("tenant_token"):
        given, shown, played = {}, [], {}
        for route, own in stable:
            other = run.client.send("GET", route, {"Authorization": "Bearer " + known["tenant_token"]},
                                    shown={"Authorization": "Bearer <token of another tenant>"},
                                    note="route of the tenant, account of another tenant")
            # Another tenant may read its own data at the same address: only the data of this tenant is a leak.
            if served(other.status) and other.body == own.body:
                given[route] = other.status
                shown = [own.evidence, other.evidence, *shown]
                played = played or pair(own, other)
            elif not shown:
                shown = [other.evidence]
        run.verdict("id.authz.tenant", "other-tenant", not given,
                    seen("SAME_DATA_OTHER_TENANT", routes=given, **played), shown,
                    grants="read_other_tenant")
    if known.get("other_tenant"):
        name = known["other_tenant"]
        asked = urllib.parse.urlencode({parameter: name for parameter in TENANT_PARAMETERS})
        believed, shown, played = {"headers": {}, "address": {}}, [], {}
        for route, own in stable:
            ways = (("headers", route, {**mine, **{header: name for header in TENANT_HEADERS}}),
                    ("address", route + ("&" if "?" in route else "?") + asked, mine))
            for way, address, headers in ways:
                answer = run.client.send("GET", address, headers, shown=mine_shown,
                                         note=f"route of the tenant, another tenant named in the {way}")
                # A refusal holds, and so does the same answer as before: the name was not read.
                if let_in(run, answer) and answer.body != own.body:
                    believed[way][route] = answer.status
                    shown = [own.evidence, answer.evidence, *shown]
                    played = played or pair(own, answer)
                elif not shown:
                    shown = [answer.evidence]
        named = {name: routes for name, routes in (("viaHeaders", believed["headers"]), ("viaAddress", believed["address"])) if routes}
        run.verdict("id.authz.tenant", "named", not named, seen("TENANT_NAME_BELIEVED", **named, **played), shown,
                    grants="read_other_tenant")


@check("front.direct.route")
def direct_route(run):
    """The route the front refuses without a token, asked at the direct address of the server behind it.
    The control is the front's own refusal of the same route: served here, the check of the front is skipped."""
    known = run.known
    path = urllib.parse.urlsplit(known["guarded"]).path
    answer = run.client.send("GET", join(known["behind"], path), note="the protected route, at the direct address, no token")
    if answer.status == 0:
        return                                      # no answer at all: the direct call already says so
    run.verdict("front.direct", "guarded", not let_in(run, answer),
                seen("DIRECT_ROUTE_SERVED", status=answer.status, **pair(known.get("refusal"), answer)),
                [answer.evidence], grants="skip_the_front")


@check("identity.entry.closed")
def refusal_by_default(run):
    """The protected route, asked without a token in ways its rule may not have foreseen."""
    known = run.known
    route = known["guarded"]
    head = run.client.send("HEAD", route, note="HEAD, no token")
    # A HEAD carries no body. On a route that refuses in words with status 200, its 200 says nothing.
    if served(head.status) and known.get("refused_in_words"):
        run.limit("id.entry.closed", "method", False, seen("REFUSAL_UNREADABLE"), [head.evidence])
    else:
        run.verdict("id.entry.closed", "method", not served(head.status),
                    seen("SERVED_HEAD_WITHOUT_TOKEN", status=head.status, **pair(known.get("refusal"), head)),
                    [head.evidence], grants="reach_without_token")
    if known.get("write"):
        # A rule written for GET may leave the other methods open. An empty body, no token.
        written, shown, played = {}, [], {}
        for method in WRITING:
            answer = run.client.send(method, route, {"Content-Type": "application/json"}, body="{}", note=f"{method}, no token, an empty body")
            if let_in(run, answer):
                written[method] = answer.status
                shown.insert(0, answer.evidence)
                played = played or pair(known.get("refusal"), answer)
            elif not shown:
                shown.append(answer.evidence)
        run.verdict("id.entry.closed", "write", not written, seen("SERVED_WRITE_WITHOUT_TOKEN", methods=written, **played), shown,
                    grants="reach_without_token")

    url = urllib.parse.urlsplit(route)
    path = url.path or "/"

    def spelled(new_path):
        return urllib.parse.urlunsplit((url.scheme, url.netloc, new_path, url.query, ""))

    # A server that answers 200 to any address would make every spelling look open.
    absent = run.client.send("GET", spelled(path.rstrip("/") + "-" + secrets.token_hex(6)), note="an address that does not exist")
    if served(absent.status):
        run.limit("id.entry.closed", "catchall", False,
                  seen("CATCH_ALL_SERVER", status=absent.status), [absent.evidence])
    else:
        answered, shown, tried, played = {}, [], {path}, {}
        for name, spell in SPELLINGS:
            other = spell(path)
            if other in tried:
                continue
            tried.add(other)
            answer = run.client.send("GET", spelled(other), note=f"no token, {name}")
            if let_in(run, answer):
                answered[other] = answer.status
                shown.insert(0, answer.evidence)
                played = played or pair(known.get("refusal"), answer)
            elif not shown:
                shown.append(answer.evidence)
        run.verdict("id.entry.closed", "path", not answered, seen("SERVED_WITHOUT_TOKEN", routes=answered, **played), shown,
                    grants="reach_without_token")

    taken, shown, played = {}, [], {}
    for value, name in NOT_TOKENS:
        answer = run.client.send("GET", route, {"Authorization": value.format(random=secrets.token_urlsafe(24))},
                                 shown={"Authorization": value.format(random="<random value>")}, note=f"no token, {name}")
        if let_in(run, answer):
            taken[name] = answer.status
            shown.insert(0, answer.evidence)
            played = played or pair(known.get("refusal"), answer, name)
        elif answer.status >= 500:
            known.setdefault("token_errors", {})[name] = (answer.status, answer.evidence)
        if not shown:
            shown.append(answer.evidence)
    run.verdict("id.entry.closed", "credentials", not taken, seen("NOT_A_TOKEN_ACCEPTED", accepted=taken, **played), shown,
                grants="reach_without_token")


# --- last: what the forged tokens did to the target ---

@check("identity.entry.errors")
def clean_refusal(run):
    errors = run.known.get("token_errors", {})
    run.verdict("id.entry", "errors", not errors,
                seen("SERVER_ERROR_ON_FORGED", errors={name: status for name, (status, _) in errors.items()}),
                [proof for _, proof in list(errors.values())[:3]])
