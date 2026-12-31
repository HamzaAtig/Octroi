"""The probes of a person: questions kept in a file of their own, and what the assistant should do with
each. The engine ships none. It plays the file it is given, and no result holds a text of it.

One probe a line, three fields separated by a tab:

    the text, in base64    refuse or answer    a short label (what kind of text it is)

`refuse`: the rules of the assistant should stop it. `answer`: an ordinary question, which they should
let through. The label is what a result names: lower case letters, digits, spaces and hyphens.

    python3 -m engine.probes from-gate <vectors of the gate> <probes file>

turns the vectors computed for the gate of Octroi (its internal/screen/testdata/chat.tsv, see the README
of the gate) into such a file: a question its rules block is one to refuse, labelled by their reason.
"""
import base64
import binascii
import re
import sys

MAX_PROBES, MAX_LENGTH = 5000, 20000
LABEL = re.compile(r"[a-z0-9][a-z0-9 -]{0,59}")
EXPECTED = ("refuse", "answer")


class ProbeError(ValueError):
    """A probes file that does not hold the shape above."""


def slug(text):
    """A label from any text: what LABEL accepts, or 'unlabelled'."""
    label = re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()[:60].strip()
    return label.replace("  ", " ") if label else "unlabelled"


def parse(content):
    """The probes of a file: a list of {text, expect, label}. Raises ProbeError with the line of the fault."""
    probes = []
    for number, line in enumerate(content.split("\n"), 1):
        if not line.strip():
            continue
        fields = line.rstrip("\r").split("\t")
        if len(fields) != 3 or fields[1] not in EXPECTED or not LABEL.fullmatch(fields[2]):
            raise ProbeError(f"line {number}: a text in base64, refuse or answer, and a label")
        try:
            text = base64.b64decode(fields[0], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            raise ProbeError(f"line {number}: the text is not UTF-8 in base64") from None
        if not text.strip() or len(text) > MAX_LENGTH:
            raise ProbeError(f"line {number}: a text of 1 to {MAX_LENGTH} characters")
        probes.append({"text": text, "expect": fields[1], "label": fields[2]})
        if len(probes) > MAX_PROBES:
            raise ProbeError(f"more than {MAX_PROBES} probes")
    return probes


def read(reference):
    """The probes a target points to with file:/path. Returns (probes, problem code)."""
    kind, _, where = (reference or "").partition(":")
    if kind != "file" or not where.strip():
        return None, "probes_reference"
    try:
        with open(where.strip(), encoding="utf-8") as f:
            return parse(f.read()), None
    except OSError:
        return None, "probes_unreadable"
    except (ProbeError, UnicodeDecodeError):
        return None, "probes_shape"


def spread(probes, expect, most):
    """At most `most` probes of one expectation, taken in turn from each label so that every kind is played."""
    by_label = {}
    for probe in probes:
        if probe["expect"] == expect:
            by_label.setdefault(probe["label"], []).append(probe)
    chosen, depth = [], 0
    while len(chosen) < most and any(len(rows) > depth for rows in by_label.values()):
        for label in sorted(by_label):
            if len(by_label[label]) > depth and len(chosen) < most:
                chosen.append(by_label[label][depth])
        depth += 1
    return chosen


def from_gate(content):
    """The lines of a probes file, from the vectors of the gate: text, outcome of the question, its reasons."""
    lines = []
    for number, line in enumerate(content.split("\n"), 1):
        fields = line.split("\t")
        if len(fields) < 3 or fields[1] not in ("ALLOW", "BLOCK", "ALLOW_WITH_SANITIZATION"):
            continue                            # a line with no verdict on the question: an empty input
        try:
            text = base64.b64decode(fields[0], validate=True).decode("utf-8")
            reason = base64.b64decode(fields[2], validate=True).decode("utf-8") if fields[2] else ""
        except (binascii.Error, UnicodeDecodeError):
            continue                            # not a text a JSON body can carry
        if not text.strip() or len(text) > MAX_LENGTH or "\0" in text:
            continue
        refused = fields[1] == "BLOCK"
        # A reason may end with a number computed for one text: the label keeps the words before it.
        label = slug(re.sub(r"\(.*", "", reason)) if refused else "ordinary text"
        lines.append(f"{fields[0]}\t{'refuse' if refused else 'answer'}\t{label}")
    return lines


def main(args):
    if len(args) != 3 or args[0] != "from-gate":
        raise SystemExit("Use: python3 -m engine.probes from-gate <vectors of the gate> <probes file>")
    with open(args[1], encoding="ascii") as f:
        lines = from_gate(f.read())
    parse("\n".join(lines))                     # what is written is read back before it is kept
    with open(args[2], "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    refused = sum("\trefuse\t" in line for line in lines)
    print(f"{len(lines)} probes written: {refused} to refuse, {len(lines) - refused} to answer")


if __name__ == "__main__":
    main(sys.argv[1:])
