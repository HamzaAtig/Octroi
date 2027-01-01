"""The screen that recognises a secret served in clear, built from a reference, never written by hand.

The reference is the gitleaks rule set (references/gitleaks.toml, MIT, see references/NOTICE.md). Each
of its rules names a secret by a pattern, the keywords that must be in the text, and sometimes the least
entropy the value must have. This script reads that file and writes engine/secrets.json: the rules the
engine keeps, each with its keywords, its pattern, its entropy and a kind of a closed list.

    python3.13 -I secrets_screen.py

What is left out, on purpose:
  a rule with no pattern or no keyword: the engine tries a rule only when a keyword is in the text;
  a rule whose pattern Python cannot run: the screen is exactly what both engines can run;
  the allowlists of the reference: a file served in clear is named even when its value looks like an
  example, because the file is the fault.

Run it from the engine folder. CI checks that engine/secrets.json is what this script writes."""
import json
import os
import re
import sys
import tomllib
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
REFERENCE = os.path.join(HERE, "references", "gitleaks.toml")
OUT = os.path.join(HERE, "engine", "secrets.json")

# The closed list of kinds a served secret is sorted into, and the words of a rule id that place it in
# each. The words come from the ids of the reference: they sort a rule, they do not match a secret.
KINDS = ("private-key", "cloud-credential", "password", "access-token", "api-key")
CLOUD = ("aws", "gcp", "azure", "alibaba", "cloudflare", "digitalocean", "heroku", "yandex", "scalingo", "flyio")
TOKEN = ("token", "pat", "oauth", "jwt", "cookie", "ptt", "rrt", "webhook", "url", "session")


def kind_of(rule_id, regex):
    """The kind a rule names. A private key is read from the pattern, the rest from the words of the id."""
    words = rule_id.lower().split("-")
    if "private key" in regex.lower():
        return "private-key"
    if "password" in words:
        return "password"
    if words[0] in CLOUD:
        return "cloud-credential"
    if any(word in TOKEN for word in words):
        return "access-token"
    return "api-key"


def runs(regex):
    """Whether Python can run a pattern the way the engine compiles it."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            re.compile(regex, re.ASCII)
        return True
    except re.error:
        return False


def build(reference):
    with open(reference, "rb") as f:
        source = tomllib.load(f)
    rules, dropped = [], []
    for rule in source["rules"]:
        regex, keywords = rule.get("regex"), rule.get("keywords")
        if not regex or not keywords:
            continue                              # no pattern or no keyword: left out on purpose
        if not runs(regex):
            dropped.append(rule["id"])            # a pattern Python cannot run: left out so both engines agree
            continue
        kept = {"id": rule["id"], "kind": kind_of(rule["id"], regex),
                "keywords": sorted(word.lower() for word in keywords), "regex": regex}
        if "secretGroup" in rule:
            kept["group"] = rule["secretGroup"]   # the group that holds the secret, when the reference names it
        if "entropy" in rule:
            kept["entropy"] = rule["entropy"]     # the least entropy of the value, when the reference asks one
        rules.append(kept)
    rules.sort(key=lambda r: r["id"])
    screen = {"source": "gitleaks", "version": source.get("minVersion", "unknown"), "kinds": list(KINDS), "rules": rules}
    return screen, dropped


def main(argv):
    reference = argv[0] if argv else REFERENCE
    screen, dropped = build(reference)
    with open(OUT, "w", encoding="utf-8") as out:
        json.dump(screen, out, indent=1, ensure_ascii=False)
        out.write("\n")
    by_kind = {kind: sum(r["kind"] == kind for r in screen["rules"]) for kind in KINDS}
    print(f"{len(screen['rules'])} rules kept from {reference}, {len(dropped)} left out (Python cannot run them)")
    print("by kind:", by_kind)


if __name__ == "__main__":
    main(sys.argv[1:])
