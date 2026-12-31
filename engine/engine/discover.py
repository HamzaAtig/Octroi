"""Survey layer: read-only fingerprinting. It reads what the target already tells any caller,
a banner header, a session cookie, the shape of an error page, and fills the stack with it.

Two uses in one. What it finds chooses the checks of the other layers (a server named tomcat
selects the tomcat checks). And naming a product or a version in the open is itself a thing to
fix, so the same reading raises a low finding and its correction.

No request here attacks. Every request is a plain GET: the base route, then one address that
does not exist. The engine learns from the answers, it does not force them."""
import re
import secrets

from .core import check, prepare, lines, seen

LAYER = "survey"


def join(base, path):
    return path if re.match(r"https?://", path) else base.rstrip("/") + "/" + path.lstrip("/")

# A banner header names a product. Substring on the value, case ignored, first match wins.
# The order matters: "apache-coyote" is Tomcat, not Apache, so it comes first.
BANNERS = (
    ("apache-coyote", "tomcat"),
    ("tomcat", "tomcat"),
    ("websphere", "websphere"),
    ("wildfly", "jboss"),
    ("jboss", "jboss"),
    ("undertow", "jboss"),
    ("openresty", "nginx"),
    ("nginx", "nginx"),
    ("apache", "apache"),
)
# X-Powered-By and alike: a weaker hint, the application code more than the server.
POWERED = (
    ("jsp", "jsp"),
    ("servlet", "java"),
    ("jboss", "jboss"),
    ("websphere", "websphere"),
)
# A session cookie by name. JSESSIONID is any Java servlet, so it names java, not a server.
COOKIES = (
    ("ltpatoken", "websphere"),
    ("jsessionid", "java"),
)
# A proxy in front adds this header. Apigee names itself; a bare Via only says "a proxy is there".
FRONT = (
    ("apigee", "apigee"),
)
# A word in an error page body that names the stack. A normal 404 or 500 should name nothing.
ERRORS = (
    ("org.springframework", "spring"),
    ("whitelabel error page", "spring"),
    ("org.apache.struts", "struts"),
    ("apache tomcat", "tomcat"),
    ("websphere application server", "websphere"),
    ("jakarta.servlet", "java"),
    ("javax.servlet", "java"),
)


@prepare(LAYER)
def read_base(run):
    """The address the survey reads: the declared API base, or the application address."""
    bases = lines(run.target.get("apiBase")) + lines(run.target.get("appUrls"))
    if bases:
        paths = lines(run.target.get("probePath"))
        run.known["base"] = join(bases[0], paths[0]) if paths else bases[0]
        run.known["root"] = bases[0]


def hit(headers, table):
    """The first technology whose word is in the joined header values."""
    blob = " ".join(headers).lower()
    for word, technology in table:
        if word in blob:
            return word, technology
    return None, None


@check("survey.banner")
def banner(run):
    """What the server and the front say about themselves in their headers."""
    answer = run.client.send("GET", run.known["base"], note="reading the banners")
    if answer.status == 0:
        run.limit("survey.banner", "reachable", False, seen("UNREACHABLE", error=answer.body), [answer.evidence])
        run.known["base"] = None
        return
    headers = answer.headers
    server, powered = headers.get("server", ""), headers.get("x-powered-by", "")
    named = []

    word, technology = hit([server], BANNERS)
    if technology:
        run.fact("banner_server", server, [answer.evidence], technology)
        named.append(("Server", server))
    word, technology = hit([powered], POWERED)
    if technology:
        run.fact("banner_powered", powered, [answer.evidence], technology)
        named.append(("X-Powered-By", powered))

    cookies = headers.get("set-cookie", "")
    word, technology = hit([cookies], COOKIES)
    if technology:
        run.fact("banner_cookie", word.upper(), [answer.evidence], technology)

    front = headers.get("via", "") + " " + " ".join(k + ":" + v for k, v in headers.items() if k.startswith("x-"))
    word, technology = hit([front], FRONT)
    if technology:
        run.fact("banner_front", word, [answer.evidence], technology)
    elif headers.get("via"):
        run.note("proxy_unnamed", headers["via"])

    # A version is a digit next to a dot in a banner. Naming the product is a hint; naming the
    # version is worse, it points a reader straight at the known flaws of that build.
    version = any(ch.isdigit() for part in (server, powered) for ch in part)
    run.verdict("survey.banner", "quiet", not named,
                seen("PRODUCT_NAMED", headers=dict(named)) if named
                else seen("NO_PRODUCT_NAMED"), [answer.evidence])
    if named and version:
        run.limit("survey.banner", "version", True,
                  seen("VERSION_VISIBLE", versions=[v for _, v in named]), [answer.evidence])


@check("survey.errors")
def errors(run):
    """What an error page gives away. A page for an address that does not exist should name nothing."""
    url = join(run.known["root"], "/" + secrets.token_hex(8))
    answer = run.client.send("GET", url, note="an address that does not exist")
    if answer.status == 0:
        return
    word, technology = hit([answer.body], ERRORS)
    if technology:
        run.fact("error_stack", word, [answer.evidence], technology)
        run.verdict("survey.errors", "generic", False,
                    seen("ERROR_PAGE_NAMES_STACK", word=word, status=answer.status), [answer.evidence])
    else:
        run.verdict("survey.errors", "generic", True,
                    seen("ERROR_PAGE_GENERIC", status=answer.status), [answer.evidence])
