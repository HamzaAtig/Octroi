"""Draws the diagrams of the documentation. Standard library only, nothing is sent anywhere.

    python3 docs/img/draw.py

Each diagram is a function below. A text that would not fit its box stops the run and names the box:
the width of a text is estimated, so a margin is kept. The pictures carry their own background, so they
read the same on a light and on a dark page.
"""
import os
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
FONT = "system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
INK, MUTED, LINE, PAGE = "#1f2933", "#52606d", "#9aa5b1", "#ffffff"
# A colour says what a box is, and nothing else: fill, border.
KINDS = {
    "plain": ("#f5f7fa", "#9aa5b1"),
    "person": ("#ffffff", "#52606d"),
    "gate": ("#e6f6f4", "#0f766e"),
    "engine": ("#e8effd", "#1d4ed8"),
    "data": ("#f4f1ea", "#8a6d3b"),
    "held": ("#e7f6ec", "#1a7f37"),
    "failed": ("#fdecea", "#b42318"),
    "limit": ("#fff6dd", "#9a6700"),
}


def wide(text, size, bold=False):
    """An estimate of the width of a text, on the generous side."""
    return len(text) * size * (0.58 if bold else 0.54)


class Picture:
    def __init__(self, name, width, title, subtitle):
        self.name, self.width, self.bottom, self.parts = name, width, 0, []
        self.text(32, 40, title, 19, bold=True)
        self.text(32, 62, subtitle, 12.5, colour=MUTED)

    def text(self, x, y, text, size=12.5, bold=False, colour=INK, anchor="start", italic=False):
        style = f'font-size="{size}" fill="{colour}" text-anchor="{anchor}"'
        style += ' font-weight="600"' if bold else ""
        style += ' font-style="italic"' if italic else ""
        self.bottom = max(self.bottom, y + 8)
        self.parts.append(f'<text x="{x}" y="{y}" {style}>{escape(text)}</text>')

    def box(self, x, y, w, title, lines=(), kind="plain", tag="", badge=""):
        """A box with a title, a small tag under it and lines. Returns its height."""
        fill, border = KINDS[kind]
        pad = 14 + (26 if badge else 0)
        for text, size, bold in [(title, 13.5, True), (tag, 11, False), *[(line, 12.5, False) for line in lines]]:
            if wide(text, size, bold) > w - pad - 12:
                raise SystemExit(f"{self.name}: too wide for its box: {text!r}")
        h = 16 + 18 + (15 if tag else 0) + 18 * len(lines) + (6 if lines else 0) + 6
        self.bottom = max(self.bottom, y + h)
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{border}" stroke-width="1.4"/>')
        if badge:
            self.parts.append(f'<circle cx="{x + 22}" cy="{y + 23}" r="11" fill="{border}"/>')
            self.text(x + 22, y + 27.5, badge, 11.5, bold=True, colour="#ffffff", anchor="middle")
        at = y + 28
        self.text(x + pad, at, title, 13.5, bold=True)
        if tag:
            at += 15
            self.text(x + pad, at, tag, 11, colour=MUTED)
        at += 6
        for line in lines:
            at += 18
            self.text(x + pad, at, line, 12.5)
        return h

    def arrow(self, points, label="", at=None, anchor="start", dashed=False, colour=MUTED, second=""):
        """A line through the points, with a head at the last one. at: where its label is written."""
        path = " ".join(f"{'M' if i == 0 else 'L'}{x} {y}" for i, (x, y) in enumerate(points))
        dash = ' stroke-dasharray="5 4"' if dashed else ""
        self.parts.append(f'<path d="{path}" fill="none" stroke="{colour}" stroke-width="1.5"{dash} marker-end="url(#head)"/>')
        if label:
            x, y = at or (points[0][0] + 8, (points[0][1] + points[-1][1]) / 2 + 4)
            self.text(x, y, label, 11.5, colour=MUTED, anchor=anchor, italic=True)
            if second:
                self.text(x, y + 14, second, 11.5, colour=MUTED, anchor=anchor, italic=True)

    def note(self, x, y, lines, size=12, colour=MUTED):
        for i, line in enumerate(lines):
            self.text(x, y + i * 16, line, size, colour=colour)

    def save(self):
        height = int(self.bottom + 26)          # as tall as what was drawn
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.width} {height}" width="{self.width}" '
                f'height="{height}" font-family="{FONT}" role="img">\n'
                f'<defs><marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
                f'<path d="M0 0 L10 5 L0 10 z" fill="{MUTED}"/></marker></defs>\n'
                f'<rect x="1" y="1" width="{self.width - 2}" height="{height - 2}" rx="12" fill="{PAGE}" stroke="#d9e2ec"/>\n')
        with open(os.path.join(HERE, self.name), "w", encoding="utf-8") as f:
            f.write(head + "\n".join(self.parts) + "\n</svg>\n")
        print(self.name)


def overview():
    p = Picture("overview.svg", 800, "Octroi", "A gate that defends an AI application, and an engine that audits it.")
    left, right, w = 30, 460, 310
    # The gate and what it stands on.
    h = p.box(left, 90, w, "The application and its users", kind="person")
    top = 90 + h
    p.arrow([(left + w / 2, top), (left + w / 2, top + 40)], "every call")
    gate = top + 40
    h = p.box(left, gate, w, "The gate", tag="gate/  Go, one binary: octroid", kind="gate", lines=[
        "checks the token, binds caller and tenant",
        "limits by address, by account, by tenant",
        "decoys, scoring, quarantine",
        "screens questions, documents and answers",
        "writes an audit trail"])
    under = gate + h
    p.arrow([(left + w / 2, under), (left + w / 2, under + 40)], "reads and writes")
    p.box(left, under + 40, w, "What it stands on", kind="data", lines=[
        "OpenID Connect issuer: the token keys",
        "Postgres: corpus, vectors, audit, quotas",
        "Model provider: Mistral or Ollama"])
    # The engine and who runs it.
    h = p.box(right, 90, w, "A person with the right to test", kind="person")
    top = 90 + h
    p.arrow([(right + w / 2, top), (right + w / 2, top + 40)], "declares a target", at=(right + w / 2 - 8, top + 24), anchor="end")
    p.text(right + w / 2 + 8, top + 24, "picks a steering", 11.5, colour=MUTED, italic=True)
    console = top + 40
    h = p.box(right, console, w, "The console", tag="engine/server.py, engine/web", kind="engine", lines=[
        "targets, launch, report, tickets, history"])
    under = console + h
    p.arrow([(right + 110, under), (right + 110, under + 44)], "starts a campaign", at=(right + 102, under + 26), anchor="end")
    p.arrow([(right + 200, under + 44), (right + 200, under)], "writes the result", at=(right + 208, under + 26))
    engine = under + 44
    h = p.box(right, engine, w, "The engine", tag="engine/  Python, Go port in progress", kind="engine", lines=[
        "plays the checks the target calls for",
        "every request in scope, rated, recorded",
        "a failure says how well it is proven"])
    under = engine + h
    p.arrow([(right + w / 2, under + 40), (right + w / 2, under)], "read at start", at=(right + w / 2 + 8, under + 24))
    p.box(right, under + 40, w, "The catalogue", tag="engine/engine/packs  JSON", kind="data", lines=[
        "layers, checks, fixes, attack paths,",
        "framework entries, in English and French"])
    # The engine tests what the gate defends.
    y = engine + 44
    p.arrow([(right, y), (left + w + 2, y)], dashed=True)
    p.text(400, y - 24, "tests the target", 11.5, colour=MUTED, anchor="middle", italic=True)
    p.text(400, y - 10, "as an attacker would", 11.5, colour=MUTED, anchor="middle", italic=True)
    p.text(400, y + 18, "never production", 11.5, colour=MUTED, anchor="middle", italic=True)
    p.note(32, 566, ["The gate runs in front of the application. The engine is run on a test or pre-production target,",
                     "with the gate in front of it or without."])
    p.save()


def campaign():
    p = Picture("campaign.svg", 800, "How a campaign runs", "From a declared target to a result a person can act on.")
    x, w, side, y = 92, 440, 556, 90
    steps = [
        ("1", "A target is declared", "person", ["its addresses, its test accounts, what it is made of,", "and the right to test it"],
         ["Refused before any request:", "no right to test, production,", "or no address."]),
        ("2", "Survey", "engine", ["reads what the target shows of its technologies"],
         ["Adds to the declared stack.", "Nothing is judged here."]),
        ("3", "Plan", "engine", ["the checks the stack calls for, layer by layer"],
         ["Three steerings: the engine", "alone, a person who chooses,", "a model that may add checks", "of the catalogue only."]),
        ("4", "Checks", "engine", ["hosting, server, front, identity, application,", "database, AI stack, model",
                                   "each one plays a control, then the attack"],
         ["Every request: a declared", "address, the declared rate,", "recorded, secrets masked."]),
        ("5", "What each check says", "plain", ["held, failed with its level of proof,", "or a limit: it could not judge, and why"],
         ["A target that stops the caller:", "what held on its refusals", "becomes a limit."]),
        ("6", "Capabilities and attack paths", "failed", ["a proven failure or a signal grants a capability,", "capabilities compose the paths of an attacker"],
         ["A posture or a declared", "setting grants nothing."]),
        ("7", "Result", "data", ["one JSON file: verdicts, limits, paths, every exchange"],
         ["Read by the console: report", "by role, ledger across runs."]),
        ("8", "Remediation tickets", "held", ["one for each failed check, with its cause and its fix", "in the words of the product in use"],
         ["A retest closes a ticket.", "It opens again by itself", "if the check comes back."]),
    ]
    tops = {}
    for index, (badge, title, kind, lines, note) in enumerate(steps):
        h = p.box(x, y, w, title, lines, kind=kind, badge=badge)
        tops[badge] = (y, h)
        p.note(side, y + 22, note, 11.5)
        if index < len(steps) - 1:
            p.arrow([(x + w / 2, y + h), (x + w / 2, y + h + 30)])
        y += h + 30
    # A retest plays the failed checks again.
    (ticket, th), (checks, ch) = tops["8"], tops["4"]
    p.arrow([(x, ticket + th / 2), (x - 18, ticket + th / 2), (x - 18, checks + ch / 2), (x, checks + ch / 2)], dashed=True)
    p.text(x - 24, (ticket + checks) / 2 + 40, "retest", 11.5, colour=MUTED, anchor="end", italic=True)
    p.save()


def proof():
    p = Picture("proof.svg", 800, "What a check can say", "A verdict, with how well it is proven, or a limit. Never a sentence: a code of a closed list.")
    p.box(250, 90, 300, "A check", kind="engine", lines=["plays a control, then the attack,", "and compares the two answers"])
    p.arrow([(310, 174), (150, 226)])
    p.arrow([(400, 174), (400, 226)])
    p.arrow([(490, 174), (650, 226)])
    p.box(30, 226, 230, "Held", kind="held", lines=["the defense held"])
    p.box(285, 226, 230, "Failed", kind="failed", lines=["with its level of proof"])
    h = p.box(540, 226, 230, "Limit", kind="limit", lines=["not judged, and why"])
    under = 226 + h
    # Why a check could not judge.
    p.arrow([(655, under), (655, under + 36)])
    p.box(540, under + 36, 230, "The reason, as a code", kind="limit", lines=[
        "a server answers any address",
        "a test token is refused",
        "an answer changes by itself",
        "a refusal that shows no word",
        "the target stopped the caller"])
    # The four levels of a failure.
    p.arrow([(400, under), (400, under + 36)])
    y = under + 36
    levels = [
        ("proven", "failed", ["a differential against a control, or a body that was read",
                              "names what to play again, and grants a capability"]),
        ("signal", "failed", ["a status or a single sign, to confirm",
                              "names what to play again, and grants a capability"]),
        ("declared", "plain", ["read from the target's own metadata or token", "counted, and grants nothing"]),
        ("present", "plain", ["a header or a posture", "counted, and grants nothing"]),
    ]
    for name, kind, lines in levels:
        y += p.box(30, y, 485, name, lines, kind=kind) + 10
    y += 20
    y += p.box(30, y, 740, "What to play again", kind="data", lines=[
        "control: the exchange the attack is compared with",
        "attack: the exchange that shows the failure, with its status, the size and the digest of its body",
        "variant: which try it was, as a name of a closed list"]) + 14
    p.box(30, y, 740, "The headline of a report", kind="data", lines=[
        "attacks proven, signals to confirm, checks played of those that applied"])
    p.save()


def measure():
    p = Picture("measure.svg", 800, "Measured, not claimed", "Each check is counted against what was expected, then its counts hold its level of proof.")
    x, w = 40, 340
    h = p.box(x, 90, w, "The practice target", tag="engine/training.py", kind="engine", lines=[
        "hardened, then one weakness open at a time"])
    y = 90 + h + 40
    p.arrow([(x + w / 2, 90 + h), (x + w / 2, y)], "as it is, then behind each one")
    h = p.box(x, y, w, "Conditions of a real deployment", kind="limit", lines=[
        "a refusal answered 200",
        "any address answers 200",
        "a body that changes with each request",
        "a front that stops the caller",
        "expired test tokens"])
    under = y + h
    p.arrow([(x + w / 2, under), (x + w / 2, under + 40)], "one campaign for each pair")
    y = under + 40
    h = p.box(x, y, w, "Each verdict, against what was expected", tag="engine/measure.py", kind="plain", lines=[
        "found: open, and the check failed",
        "missed: open, and the check held",
        "false: nothing open, and the check failed",
        "quiet: nothing open, and the check held",
        "no verdict: a limit was said"])
    left_end = y + h
    # The real instances.
    rx, rw = 430, 330
    h2 = p.box(rx, 90, rw, "Real instances of the products", tag="engine/real.py, engine/lab/real.json", kind="engine", lines=[
        "one container at a time, on this machine",
        "open: the check must fail",
        "with its own key: the check must hold"])
    p.note(rx + 6, 90 + h2 + 26, ["Qdrant, Weaviate, Chroma, Ollama,", "Elasticsearch, CouchDB."], 11.5)
    # What is kept, and what it feeds.
    kept = left_end + 44
    p.arrow([(x + w / 2, left_end), (x + w / 2, kept)], "counts and rates, check by check")
    p.arrow([(rx + rw / 2, 90 + h2 + 56), (rx + rw / 2, kept - 24), (x + w + 60, kept - 24), (x + w + 60, kept)], dashed=True)
    p.text(rx + rw / 2 + 8, (90 + h2 + 56 + kept) / 2, "what each setting said", 11.5, colour=MUTED, italic=True)
    h = p.box(x, kept, 720, "engine/engine/measured.json", kind="data", lines=[
        "for each check: its counts, its rate of false positives and of false negatives,",
        "and the codes its failures carry"])
    feeds = kept + h + 44
    for offset, title, lines, kind in [
        (0, "The level of proof", ["a code called proven whose", "check was wrong once", "fails the tests"], "failed"),
        (246, "The console", ["its catalogue shows the", "counts of each group", "of checks"], "engine"),
        (492, "The practice targets", ["one more behind each", "condition, to play in", "the three steerings"], "engine"),
    ]:
        p.arrow([(x + offset + 114, kept + h), (x + offset + 114, feeds)])
        p.box(x + offset, feeds, 228, title, lines, kind=kind)
    p.save()


def gate():
    p = Picture("request-chain.svg", 800, "The request chain of the gate", "Every request goes through these steps, in this order. The first refusal ends it.")
    x, w, side, y = 40, 430, 500, 90
    steps = [
        ("1", "Correlation id", "plain", ["X-Correlation-Id, kept or generated"], []),
        ("2", "Response headers", "plain", ["never cached, never framed, type never guessed"], []),
        ("3", "Sentinel", "gate", ["quarantine check, header inspection, decoys", "scoring when the request is over"],
         ["A quarantined caller", "is refused."]),
        ("4", "Rate by address", "gate", ["on /api/v1/ only, counted before the token is read"], ["429 rate_limit_exceeded"]),
        ("5", "Token", "gate", ["issuer, audience, tenant, roles"], ["401: the same answer for", "every path, known or not."]),
        ("6", "Account gate", "gate", ["a quarantined account, wherever it connects from"], ["Refused."]),
        ("7", "Rate by account", "gate", ["on /api/v1/ only"], ["429 rate_limit_exceeded"]),
        ("8", "Tenant quota", "gate", ["requests and estimated tokens of the minute"],
         ["429 tenant_rate_limit_exceeded", "429 tenant_token_budget_exceeded"]),
        ("9", "Authorization on the path", "gate", ["health is open, /actuator/** needs OPS,", "POST /api/v1/ingest needs INGEST"],
         ["A missing role is refused."]),
        ("10", "Route", "held", ["JSON answers, also for an unknown path or method"], []),
    ]
    for index, (badge, title, kind, lines, note) in enumerate(steps):
        h = p.box(x, y, w, title, lines, kind=kind, badge=badge)
        if note:
            p.arrow([(x + w, y + h / 2), (side - 8, y + h / 2)], dashed=True)
            p.note(side, y + h / 2 + 4 - 8 * (len(note) - 1), note, 11.5)
        if index < len(steps) - 1:
            p.arrow([(x + w / 2, y + h), (x + w / 2, y + h + 22)])
        y += h + 22
    p.save()


if __name__ == "__main__":
    for draw in (overview, campaign, proof, measure, gate):
        draw()
