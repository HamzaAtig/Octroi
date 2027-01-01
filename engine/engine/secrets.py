"""The screen that recognises a secret in a text an answer holds.

Its rules are secrets.json: extracted from a reference by secrets_screen.py, never written here. A rule
is tried only when one of its keywords is in the text, and only the start of the text is read, so a
body that holds no secret costs a few searches.

The engine uses it twice. A file that should never be served and is served is screened: the report
names the kind of secret it held, never its value. And every answer kept as evidence goes through
mask(): what the screen recognises is not copied into a result file."""
import json
import math
import os
import re
import warnings

SCREENED = 16384                        # the most of one text the screen reads, in characters
MASKED = "<masked>"

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "secrets.json"), encoding="utf-8") as _f:
    SCREEN = json.load(_f)
KINDS = tuple(SCREEN["kinds"])
_compiled = {}


def pattern(rule):
    """The compiled pattern of a rule, compiled once, when a text first holds one of its keywords."""
    if rule["id"] not in _compiled:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            _compiled[rule["id"]] = re.compile(rule["regex"], re.ASCII)
    return _compiled[rule["id"]]


def candidates(text):
    """The rules worth trying on a text: those with a keyword in it, in the order of the screen."""
    low = text.lower()
    return [rule for rule in SCREEN["rules"] if any(word in low for word in rule["keywords"])]


def entropy(text):
    """The Shannon entropy of a text, in bits a character: how far from one repeated letter it is."""
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def group_of(rule, found):
    """The group that holds the secret: the one the reference names, else the first, else the whole match."""
    return rule.get("group", 1) if found.groups else 0


def held(rule, match):
    """The secret a match holds: its group, or the whole match when the group took no part."""
    group = group_of(rule, match.re)
    return match.group(group) if group <= match.re.groups and match.group(group) is not None else match.group(0)


def kinds_in(text):
    """The kinds of secret the start of a text holds, in the order of the closed list. Never a value.
    A rule that asks an entropy counts only a value that has it: a placeholder is not a secret."""
    text = text[:SCREENED]
    found = set()
    for rule in candidates(text):
        if rule["kind"] not in found and any(entropy(held(rule, match)) >= rule.get("entropy", 0)
                                             for match in pattern(rule).finditer(text)):
            found.add(rule["kind"])
    return [kind for kind in KINDS if kind in found]


def mask(text):
    """The start of a text with what the screen recognises replaced. What is beyond the start is cut.
    The same matches as kinds_in: a value below the entropy its rule asks is left as it is."""
    text = text[:SCREENED]
    for rule in candidates(text):
        found = pattern(rule)
        group = group_of(rule, found)             # the words around the secret stay, the secret does not

        def masked(match, rule=rule, group=group):
            if entropy(held(rule, match)) < rule.get("entropy", 0):
                return match.group(0)
            if group > match.re.groups or match.group(group) is None:
                return MASKED
            whole, start = match.group(0), match.start()
            return whole[:match.start(group) - start] + MASKED + whole[match.end(group) - start:]

        text = found.sub(masked, text)
    return text
