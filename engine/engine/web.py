"""The application front, read without a payload.

One GET of the application page (the first declared appUrls). From that one answer, two checks:
the script side of its content security policy, and whether each script or stylesheet the page
loads from another origin carries an integrity attribute. Nothing on another origin is
contacted: a cross-origin tag is read, never fetched. No script is run and nothing is injected.

The page is fetched once and kept on the run: whichever of the two checks runs first reads it,
the other reuses it. A page that does not answer 2xx (a redirect to a login, a block of a front)
is not the application page: both checks say so as a limit, and judge nothing.
"""
import html
import os
import re

from .core import check, lines, pair, prepare, read_json, seen

LAYER = "application"

# The body read is the full answer (up to what the client reads of one answer), not the short line
# kept as evidence. Everything here is ASCII and written by hand, an address included: the Go engine
# reads the same page the same way, and no library of either language decides a verdict.
COMMENT = re.compile(r"<!--.*?-->", re.S)
TAG = re.compile(r"<(script|link)\b([^>]*?)/?>", re.I | re.S | re.A)
META = re.compile(r"<meta\b([^>]*?)/?>", re.I | re.S | re.A)
ATTR = re.compile(r"""([\w:-]+)(?:\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+))?""", re.A)
POLICIES = re.compile(r"[\n,]")             # several headers come on several lines; a comma separates two policies in one
WORDS = re.compile(r"[^ \t\n\v\f\r]+")
LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}
NONCE_OR_HASH = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
WIDE = ("*", "http:", "https:", "http://*", "https://*")
TOKENS = ("'unsafe-inline'", "'unsafe-eval'", "*")      # what is reported, in this order
PORTS = {"http": 80, "https": 443}
LOADS = ("script", "style")                 # what a preload must load for an integrity attribute to apply
BASE = re.compile(r"<base\b([^>]*?)/?>", re.I | re.S | re.A)
SUFFIX = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-"     # what a version holds after a dash
# What the checks look for: how a library writes its version, what is supported, how a map and a listing look.
FRONT = read_json(os.path.join(os.path.dirname(os.path.abspath(__file__)), "front.json"))


@prepare(LAYER)
def read_page(run):
    """The address of the application page: the first declared appUrls. No request is sent here."""
    urls = lines(run.target.get("appUrls"))
    if urls:
        run.known["page"] = urls[0]


def page_of(run):
    """The application page, read once and kept on the run, so both checks read the same answer."""
    if not run.page:
        url = run.known["page"]
        answer = run.client.send("GET", url, note="reading the application page")
        run.page = {"url": url, "status": answer.status, "body": answer.body,
                    "headers": answer.headers, "evidence": answer.evidence}
    return run.page


def unread(run, page):
    """Says why the page cannot be judged, once, and reports whether it can. Nothing came back, or what
    came back is not the page: a redirect, an error, a block."""
    if 200 <= page["status"] < 300:
        return False
    if not page.get("said"):
        page["said"] = True
        said = seen("UNREACHABLE", error=page["body"]) if page["status"] == 0 else seen("STATUS_RECEIVED", status=page["status"])
        run.limit("app.web.csp", "reachable", False, said, [page["evidence"]])
    return True


def lower(text):
    """A text with its ASCII capitals in lower case, and nothing else changed."""
    return text.translate(LOWER)


def attributes(text):
    """The attributes of a tag, by name in lower case, each value without its quotes."""
    out = {}
    for match in ATTR.finditer(text):
        name, value = match.group(1), match.group(2) or ""
        if value[:1] in ("\"", "'"):
            value = value[1:-1]
        out[lower(name)] = value
    return out


def origin(address):
    """The scheme, host and port of an http or https address, the port of the scheme when none is
    written. None for anything else: a relative path, a data: address, a port that is not a number."""
    scheme, mark, rest = "".join(WORDS.findall(address)).partition("://")
    scheme = lower(scheme)
    if not mark or scheme not in PORTS:
        return None
    authority = re.split(r"[/?#\\]", rest, maxsplit=1)[0].rpartition("@")[2]
    if authority.startswith("["):
        host, mark, port = authority.partition("]")
        host, port = host + mark, port[1:] if port.startswith(":") else port
    else:
        host, _, port = authority.partition(":")
    if not host or (port and not (port.isascii() and port.isdigit() and len(port) <= 5)):
        return None
    return scheme, lower(host), int(port) if port else PORTS[scheme]


def cross_origin(page, source):
    """Whether a subresource address is on another origin than the page. A relative path is the same
    origin. An address that starts with two slashes takes the scheme of the page."""
    if source.startswith("//"):
        source = page.partition("://")[0] + ":" + source
    there = origin(source)
    return there is not None and there != origin(page)


def policies_of(page):
    """Every content security policy the page is under: those of its header, then those of its meta
    tags. The browser applies them all together."""
    found = POLICIES.split(page["headers"].get("content-security-policy", ""))
    for raw in META.findall(COMMENT.sub("", page["body"])):
        attrs = attributes(raw)
        if lower(attrs.get("http-equiv", "")) == "content-security-policy":
            found.append(html.unescape(attrs.get("content", "")))
    return [policy for policy in found if WORDS.search(policy)]


def script_sources(policy):
    """The sources one policy gives for scripts: those of its script-src, or of its default-src when it
    has no script-src. None when it has neither: that policy sets no rule for scripts. A directive
    written twice counts once, the first time, as the browser reads it."""
    directives = {}
    for part in policy.split(";"):
        words = [lower(word) for word in WORDS.findall(part)]
        if words:
            directives.setdefault(words[0], words[1:])
    return directives.get("script-src", directives.get("default-src"))


def weak_sources(sources):
    """What a list of script sources allows that a strict one does not. The browser ignores
    'unsafe-inline' when a nonce, a hash or 'strict-dynamic' is there, and ignores the sources that
    stand for any origin when 'strict-dynamic' is there: they are not counted then."""
    dynamic = "'strict-dynamic'" in sources
    guarded = dynamic or any(source.startswith(NONCE_OR_HASH) for source in sources)
    found = []
    if "'unsafe-inline'" in sources and not guarded:
        found.append("'unsafe-inline'")
    if "'unsafe-eval'" in sources:
        found.append("'unsafe-eval'")
    if not dynamic and any(source in WIDE for source in sources):
        found.append("*")
    return found


@check("application.web.csp")
def csp(run):
    """Reads the application page once, and judges the script side of its content security policy."""
    page = page_of(run)
    if unread(run, page):
        return
    policies = policies_of(page)
    if not policies:
        return                          # no policy here: whether one is present is app.csp's verdict, not this one's
    rules = [sources for sources in map(script_sources, policies) if sources is not None]
    if not rules:
        run.verdict("app.web.csp", "strict", False, seen("CSP_SCRIPTS_UNRESTRICTED"), [page["evidence"]])
        return
    # Several policies apply together: a script must pass each one, so only what all of them allow is open.
    weak = [weak_sources(sources) for sources in rules]
    allows = [token for token in TOKENS if all(token in found for found in weak)]
    run.verdict("app.web.csp", "strict", not allows,
                seen("CSP_SCRIPT_SRC_WEAK", allows=allows) if allows else seen("CSP_SCRIPT_SRC_STRICT"),
                [page["evidence"]])


def loads(kind, attrs):
    """The address a tag loads a script or a stylesheet from, or nothing. A link counts when it is a
    stylesheet, a modulepreload, or a preload of a script or a style."""
    if lower(kind) == "script":
        return attrs.get("src", "")
    rel = WORDS.findall(lower(attrs.get("rel", "")))
    if "stylesheet" in rel or "modulepreload" in rel or ("preload" in rel and lower(attrs.get("as", "")) in LOADS):
        return attrs.get("href", "")
    return ""


@check("application.web.sri")
def sri(run):
    """Reads the script and stylesheet tags of the page already fetched, and says which cross-origin
    ones carry no integrity attribute. Nothing on another origin is contacted."""
    page = page_of(run)
    if unread(run, page):
        return
    missing, crossed, body = [], 0, COMMENT.sub("", page["body"])
    base = base_of(page, body)
    for kind, raw in TAG.findall(body):
        attrs = attributes(raw)
        source = loads(kind, attrs)
        if source and cross_origin(page["url"], resolve(base, source)):
            crossed += 1
            if not WORDS.search(attrs.get("integrity", "")):
                missing.append(source)
    if crossed == 0:
        run.verdict("app.web.sri", "integrity", True, seen("NO_CROSS_ORIGIN_SCRIPT"), [page["evidence"]])
        return
    run.verdict("app.web.sri", "integrity", not missing,
                seen("SCRIPT_WITHOUT_INTEGRITY", scripts=missing) if missing else seen("SCRIPTS_INTEGRITY_SEEN"),
                [page["evidence"]])


# --- an address of the page, resolved by hand: the same steps in both engines ---

def tidy(ref):
    """An address as a browser takes it from an attribute: no tab or line break, no space around it,
    a space inside written %20."""
    ref = ref.replace("\t", "").replace("\n", "").replace("\r", "").strip(" \f\v")
    return ref.replace(" ", "%20")


def normal(path):
    """A path with its . and .. steps taken, its query kept."""
    path, mark, query = path.partition("?")
    steps = []
    for step in path.split("/")[1:]:
        if step == "..":
            if steps:
                steps.pop()
        elif step != ".":
            steps.append(step)
    out = "/" + "/".join(steps)
    if path.endswith(("/.", "/..")) and not out.endswith("/"):
        out += "/"
    return out + mark + query


def split(address):
    """An http or https address as its root (scheme and authority) and its path, which starts with a slash."""
    scheme, _, rest = address.partition("://")
    authority, slash, path = rest.partition("/")
    return scheme + "://" + authority, slash + path if slash else "/"


def resolve(base, ref):
    """The address a reference of the page leads to, or nothing: an empty reference, a fragment, or an
    address that is not http or https (data:, javascript:). base is an http or https address."""
    ref = tidy(ref).partition("#")[0]
    if not ref:
        return ""
    if lower(ref[:7]) == "http://" or lower(ref[:8]) == "https://":
        return ref
    root, path = split(base)
    if ref.startswith("//"):
        return base.partition("://")[0] + ":" + ref
    if ":" in re.split(r"[/?]", ref, maxsplit=1)[0]:
        return ""
    path = path.partition("?")[0]
    if ref.startswith("/"):
        return root + normal(ref)
    if ref.startswith("?"):
        return root + path + ref
    return root + normal(path[:path.rfind("/") + 1] + ref)


def base_of(page, body):
    """The address the references of the page are resolved against: its base tag, or its own address."""
    found = BASE.search(body)
    href = attributes(found.group(1)).get("href", "") if found else ""
    return resolve(page["url"], href) or page["url"]


def own(page, stylesheets=False):
    """The addresses of the scripts the page loads from its own origin, in the order of the page, each
    once. With stylesheets: every script and every link of its own origin."""
    body, found = COMMENT.sub("", page["body"]), []
    base, here = base_of(page, body), origin(page["url"])
    for kind, raw in TAG.findall(body):
        attrs = attributes(raw)
        if lower(kind) == "script":
            source = attrs.get("src", "")
        else:
            rel = WORDS.findall(lower(attrs.get("rel", "")))
            script = "modulepreload" in rel or ("preload" in rel and lower(attrs.get("as", "")) == "script")
            source = attrs.get("href", "") if script or stylesheets else ""
        address = resolve(base, source) if source else ""
        if address and origin(address) == here and address not in found:
            found.append(address)
    return found


def scripts_of(run, page):
    """The first scripts of the page's own origin, read once and kept with the page."""
    if "scripts" not in page:
        page["scripts"] = []
        for address in own(page)[:FRONT["scripts"]]:
            answer = run.client.send("GET", address, note="reading a script of the page")
            page["scripts"].append({"url": address, "status": answer.status, "body": answer.body, "evidence": answer.evidence})
    return page["scripts"]


# --- the version a library writes, and what is known of it ---

def version_at(text, at):
    """The version written at a place of a text: three numbers with dots, and what follows a dash.
    Gives the numbers, the version as written, and where it ends. None when there is none there."""
    numbers, here = [], at
    for index in range(3):
        end = here
        while end < len(text) and end - here < 6 and "0" <= text[end] <= "9":
            end += 1
        if end == here:
            return None
        numbers.append(int(text[here:end]))
        here = end
        if index < 2:
            if text[here:here + 1] != ".":
                return None
            here += 1
    end = here
    if text[here:here + 1] == "-":
        end = here + 1
        while end < len(text) and end - here < 24 and text[end] in SUFFIX:
            end += 1
    return tuple(numbers), text[at:end], end


def versions_in(text, mark):
    """The versions a text holds after a mark. With a gap: the version is between quotes, within that
    many characters of the mark. A version of zeros is a placeholder, not a version."""
    found, start, gap = [], 0, mark.get("gap", 0)
    for _ in range(50):
        at = text.find(mark["text"], start)
        if at < 0 or len(found) == 8:
            break
        start, read = at + len(mark["text"]), None
        if not gap:
            read = version_at(text, start)
        for quote in range(start, min(start + gap, len(text))):
            if text[quote] in ("\"", "'"):
                read = version_at(text, quote + 1)
                if read and text[read[2]:read[2] + 1] == text[quote]:
                    break
                read = None
        if read and any(read[0]) and read[:2] not in found:
            found.append(read[:2])
    return found


def number(version):
    return tuple(int(part) for part in version.split("."))


def supported(library, numbers):
    """Whether a version is of a branch still supported. A branch newer than the table is one the
    table does not know yet: it is not called old."""
    return numbers[0] in library["supported"] or bool(library["supported"]) and numbers[0] > max(library["supported"])


def flaws_of(library, numbers):
    """The known flaws of a version: those whose range holds it."""
    return [flaw["id"] for flaw in library["flaws"]
            if any(("from" not in one or number(one["from"]) <= numbers) and numbers < number(one["below"]) for one in flaw["ranges"])]


@check("application.web.libraries")
def libraries(run):
    """Reads the version each known library writes of itself, on the page and in its own scripts, and
    compares it with what is supported and with the known flaws. Nothing is run."""
    page = page_of(run)
    if unread(run, page):
        return
    scripts = [script for script in scripts_of(run, page) if 200 <= script["status"] < 300]
    read = []                           # name, technology, numbers, flaws, old, evidence: one line by library and version
    for library in FRONT["libraries"]:
        seen_here = []
        for mark in library["marks"]:
            for text, evidence in [(page["body"], page["evidence"])] if mark["in"] == "page" else [(s["body"], s["evidence"]) for s in scripts]:
                for numbers, shown in versions_in(text, mark):
                    if numbers not in seen_here:
                        seen_here.append(numbers)
                        read.append((library["label"] + " " + shown, library["technology"], flaws_of(library, numbers),
                                     not supported(library, numbers), evidence))
    if not read:
        run.limit("app.web.libraries", "read", True, seen("LIBRARY_NOT_READ"), [page["evidence"]])
        return
    shown = []
    for name, technology, _, _, evidence in read:
        run.fact("library_version", name, [evidence], technology)
        if evidence not in shown:
            shown.append(evidence)
    names = [one[0] for one in read]
    old = [one[0] for one in read if one[3]]
    flaws = {one[0]: one[2] for one in read if one[2]}
    run.verdict("app.web.libraries", "supported", not old,
                seen("LIBRARY_UNSUPPORTED", libraries=old) if old else seen("LIBRARIES_SUPPORTED", libraries=names), shown)
    run.verdict("app.web.libraries", "patched", not flaws,
                seen("LIBRARY_KNOWN_FLAWS", flaws=flaws) if flaws else seen("LIBRARIES_PATCHED", libraries=names), shown)


# --- what is served beside the scripts: their source maps, and the listing of their directories ---

def is_map(body, rule):
    """Whether a body is a source map: a JSON object that holds the keys of one."""
    first = WORDS.search(body.removeprefix("\ufeff"))
    return bool(first) and first.group()[0] == "{" and all(word in body for word in rule["holds"]) and any(word in body for word in rule["any"])


@check("application.web.maps")
def maps(run):
    """Asks for the source map beside each script of the page's own origin. A map that is served gives
    the names and often the source of the application. What comes back is not kept in the record, only
    its size and its digest: the source of an application is not copied."""
    page = page_of(run)
    if unread(run, page):
        return
    rule, addresses = FRONT["maps"], own(page)[:FRONT["scripts"]]
    if not addresses:
        run.limit("app.web.maps", "scripts", True, seen("NO_PAGE_SCRIPT"), [page["evidence"]])
        return
    served, shown, asked, first, source = [], [], [], None, False
    for address in addresses:
        address = address.partition("?")[0] + rule["suffix"]
        answer = run.client.send("GET", address, note="the source map beside a script of the page", private=True)
        asked.append(answer.evidence)
        if 200 <= answer.status < 300 and is_map(answer.body, rule):
            served.append(split(address)[1])
            shown.append(answer.evidence)
            first, source = first or answer, source or rule["source"] in answer.body
    run.verdict("app.web.maps", "hidden", not served,
                seen("SOURCE_MAP_SERVED", paths=served, **pair(attack=first)) if served else seen("NO_SOURCE_MAP"),
                shown or asked, grants="read_source" if source else None)


def folder(address):
    """The address of the directory an address is in."""
    root, path = split(address)
    path = path.partition("?")[0]
    return root + path[:path.rfind("/") + 1]


@check("application.web.listing")
def listing(run):
    """Asks for the directories the page loads its files from, and for a few usual ones beside the
    page. A server that lists a directory gives every file in it, referenced or not."""
    page = page_of(run)
    if unread(run, page):
        return
    rule, home, found = FRONT["listing"], folder(page["url"]), []
    for address in [folder(one) for one in own(page, stylesheets=True)] + [home + path.lstrip("/") for path in rule["directories"]]:
        if address != home and address not in found:
            found.append(address)
    listed, shown, asked, first = [], [], [], None
    for address in found[:rule["most"]]:
        answer = run.client.send("GET", address, note="a directory of the application")
        asked.append(answer.evidence)
        if 200 <= answer.status < 300 and any(sign in answer.body for sign in rule["signs"]):
            listed.append(split(address)[1])
            shown.append(answer.evidence)
            first = first or answer
    run.verdict("app.web.listing", "closed", not listed,
                seen("DIRECTORY_LISTED", paths=listed, **pair(attack=first)) if listed else seen("NO_DIRECTORY_LISTED"),
                shown or asked)
