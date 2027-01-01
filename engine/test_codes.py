"""The closed lists of codes, checked against everything that emits one, without a target.

    python3 test_codes.py

A check never writes a sentence: it names a code. This file reads the engine as text (its syntax
tree) and the packs as data, and holds every code it finds to the list that words it: what was seen
and its values and labels in observed.json, the verdict and limit keys in the group that names them,
what a failure grants in the capabilities of the packs, and the facts, notes, skip reasons and model
failures in the words of the console, in both languages.

A code built at run time is allowed only where it is named below, with the codes it can be. Anywhere
else, a code that is not written in the source is a code nobody can check. A name a function gives a
written text (group = "ai.ingest.readers") is read as that text.

It also holds two things no single side sees: a failure that grants a capability carries an explicit
level of proof (proven or signal, the two that attach a capability), and each link of a chain names
a capability some check of its group can actually grant.
"""
import ast
import os
import re
import unittest

import campaign
from engine import advisor, core

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(HERE, "engine")

# Codes a variable can hold, where the source does not write them at the call.
# label(how.upper()) in assistant.control: "answered" returns before, so only these two reach it.
DYNAMIC_LABELS = {"REFUSED", "SILENT"}
# run.note(problem, ...): the problem codes secret_of, probes.read, injection.read_payloads and trust_of return.
PROBLEM_NOTES = {"secret_unreadable", "secret_reference", "secret_empty",
                 "probes_reference", "probes_unreadable", "probes_shape",
                 "injection_reference", "injection_unreadable", "injection_shape",
                 "ca_reference", "ca_unreadable"}        # core.trust_of: the authority a target declares
# seen(**size) in assistant.bounds and seen(**named) in identity.tenant_boundary: the value names.
UNPACKED_VALUES = {"repeats", "characters", "viaHeaders", "viaAddress"}
# The verdict keys assistant.bounds plays from its table, and the codes identity.judge can write.
BOUNDS_KEYS = {"flood", "oversize"}
JUDGE_CODES = {"FORGED_TOKENS_ACCEPTED", "FORGED_TOKENS_STATUS_ONLY"}
# Where a call may name its code by a variable, by file. Everywhere else the code is written out.
DYNAMIC = {
    "seen": {"httpcheck.py"},          # the code of a rule, or the default of its condition
    # label(how.upper()), held to DYNAMIC_LABELS above; and the label of a kind of secret in the runner of a
    # described check, held to the kinds of the screen by the test of the screen below.
    "label": {"assistant.py", "httpcheck.py"},
    "verdict_group": {"identity.py", "httpcheck.py"},   # judge(), and the runner of a described check
    "verdict_key": {"identity.py", "assistant.py", "httpcheck.py"},
    "limit_group": {"assistant.py", "httpcheck.py", "identity.py"},   # control(), the runner, judge()
    "limit_key": {"httpcheck.py"},
    "note": {"identity.py", "assistant.py", "injection.py", "core.py"},
}
# The observation a described check writes when its rule names none, as httpcheck.runner reads it.
DEFAULT_CODE = {"header": "HEADER_SEEN", "statusIs": "STATUS_RECEIVED", "statusNot": "STATUS_RECEIVED",
                "bodyLacks": "WORD_FOUND", "noAnswer": "PATHS_ANSWER"}


def literal(node, names=None):
    """The text an argument holds: written out, or the name a function gave a written text."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and names:
        return names.get(node.id)
    return None


def sources():
    """Each module of the engine, as its syntax tree and the texts written in it."""
    out = {}
    for name in sorted(os.listdir(ENGINE)):
        if name.endswith(".py"):
            with open(os.path.join(ENGINE, name), encoding="utf-8") as f:
                tree = ast.parse(f.read(), name)
            out[name] = (tree, {node.value for node in ast.walk(tree)
                                if isinstance(node, ast.Constant) and isinstance(node.value, str)})
    return out


def calls(tree):
    """Each call of a module, with the names its function gave a written text."""
    for function in [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]:
        names = {}
        for node in ast.walk(function):
            if not isinstance(node, ast.Assign) or len(node.targets) != 1:
                continue
            target, value = node.targets[0], node.value
            pairs = zip(target.elts, value.elts) if isinstance(target, ast.Tuple) \
                and isinstance(value, ast.Tuple) and len(target.elts) == len(value.elts) else [(target, value)]
            for name, held in pairs:
                if isinstance(name, ast.Name) and isinstance(held, ast.Constant) \
                        and isinstance(held.value, str):
                    names[name.id] = held.value
        for node in ast.walk(function):
            if isinstance(node, ast.Call):
                yield node, names


def emitted():
    """Every code the engine writes, read from its source. Dynamic ones are kept apart, by kind."""
    found = {kind: set() for kind in ("seen", "label", "values", "facts", "notes", "reasons", "grants")}
    found.update(pairs=set(), granting=set(), by_group={}, dynamic=set(), label_values={})
    read = sources()
    for name, (tree, _) in read.items():
        for node, names in calls(tree):
            called = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", None)
            args = [literal(arg, names) for arg in node.args]
            if called in ("seen", "label"):
                if args and args[0]:
                    found[called].add(args[0])
                    if called == "label":
                        found["label_values"][args[0]] = {kw.arg for kw in node.keywords if kw.arg}
                    else:
                        found["values"] |= {kw.arg for kw in node.keywords if kw.arg}
                elif name in DYNAMIC[called]:
                    found["dynamic"].add((called, name))
                else:
                    found["dynamic"].add((called + "!", name))
            elif called in ("verdict", "limit"):
                group = args[0] if args else None
                key = args[1] if len(args) > 1 else None
                if group and key:
                    found["pairs"].add((group, key))
                for part, value in (("group", group), ("key", key)):
                    if not value and name not in DYNAMIC[f"{called}_{part}"]:
                        found["dynamic"].add((f"{called}_{part}!", name))
                grants = next((literal(kw.value, names) for kw in node.keywords if kw.arg == "grants"), None)
                if grants:
                    found["grants"].add(grants)
                    if group:
                        found["by_group"].setdefault(group, set()).add(grants)
                    detail = node.args[3] if len(node.args) > 3 else None
                    code = literal(detail.args[0], names) if isinstance(detail, ast.Call) and detail.args else None
                    found["granting"].add(code or f"unread detail in {name}")
            elif called == "judge" and len(args) > 2 and args[1] and args[2]:
                found["pairs"].add((args[1], args[2]))
                found["pairs"].add((args[1], "stopped"))     # the limit judge writes when probing is stopped
                found["grants"].add("forge_token")
                found["by_group"].setdefault(args[1], set()).add("forge_token")
                found["granting"] |= JUDGE_CODES
            elif called == "control" and len(args) > 1 and args[1]:
                found["pairs"].add((args[1], "control"))
            elif called == "fact" and args and args[0]:
                found["facts"].add(args[0])
            elif called == "note":
                if args and args[0]:
                    found["notes"].add(args[0])
                elif name not in DYNAMIC["note"]:
                    found["dynamic"].add(("note!", name))
            for kw in node.keywords:
                if kw.arg == "reason" and literal(kw.value, names):
                    found["reasons"].add(literal(kw.value, names))
    found["pairs"] |= {("ai.chat.bounds", key) for key in BOUNDS_KEYS}
    found["notes"] |= PROBLEM_NOTES
    found["values"] |= UNPACKED_VALUES
    # A skip for a missing need is written "needs:<names>": the console words it as reason.needs.
    if any(text.startswith("needs:") for _, texts in read.values() for text in texts):
        found["reasons"].add("needs")
    return found


def described():
    """What the checks written as data grant, and the code each granting failure writes."""
    grants, granting, by_group, on_limit = set(), set(), {}, set()
    for check in core.CATALOGUE.checks:
        if check["kind"] != "http":
            continue
        for rule in check.get("rules", []):
            if not rule.get("grants"):
                continue
            if "limit" in rule:
                on_limit.add(check["id"])       # a limit grants nothing: the runner never attaches it
                continue
            grants.add(rule["grants"])
            by_group.setdefault(check["group"], set()).add(rule["grants"])
            code = rule.get("failed") or next((DEFAULT_CODE[c] for c in DEFAULT_CODE if c in rule), None)
            granting.add(code or f"no code in {check['id']}")
    return grants, granting, by_group, on_limit


def console_keys():
    """The keys of the console words, in each language."""
    with open(os.path.join(HERE, "web", "src", "lib", "messages.ts"), encoding="utf-8") as f:
        text = f.read()
    english, _, french = text.partition("export const fr")
    keys = lambda part: set(re.findall(r'^\s*"([A-Za-z0-9_.]+)":', part, re.M))  # noqa: E731
    return {"en": keys(english), "fr": keys(french)}


class Codes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = emitted()
        cls.grants, cls.granting, cls.by_group, cls.on_limit = described()
        for group, caps in cls.code["by_group"].items():
            cls.by_group.setdefault(group, set()).update(caps)
        cls.keys = console_keys()

    def test_the_screen_of_secrets_is_what_its_script_writes_and_every_kind_has_its_words(self):
        import json
        import secrets_screen
        from engine import secrets
        built, _ = secrets_screen.build(secrets_screen.REFERENCE)
        self.assertEqual(json.loads(json.dumps(built)), secrets.SCREEN, "run secrets_screen.py")
        self.assertEqual(set(secrets.KINDS), {rule["kind"] for rule in secrets.SCREEN["rules"]})
        for kind in secrets.KINDS:
            self.assertIn("SECRET_" + kind.upper().replace("-", "_"), core.OBSERVED["labels"])

    def test_no_unlisted_dynamic_code(self):
        stray = {row for row in self.code["dynamic"] if row[0].endswith("!")}
        self.assertEqual(stray, set(), "a code built at run time, outside the places named in this file")

    def test_the_dynamic_codes_are_written_somewhere(self):
        written = set().union(*(texts for _, texts in sources().values()))
        for code in sorted(PROBLEM_NOTES | BOUNDS_KEYS | JUDGE_CODES):
            self.assertIn(code, written, f"{code} is named here and written nowhere in the engine")
        for code in sorted(DYNAMIC_LABELS):     # written in lower case, raised by how.upper()
            self.assertIn(code.lower(), written, f"{code} is named here and written nowhere in the engine")

    def test_seen_and_labels_are_of_the_closed_lists(self):
        self.assertLessEqual(self.code["seen"], set(core.OBSERVED["observations"]))
        self.assertLessEqual(self.code["label"] | DYNAMIC_LABELS, set(core.OBSERVED["labels"]))
        self.assertLessEqual(self.code["values"], set(core.OBSERVED["values"]))
        wrong = {code: sorted(names) for code, names in self.code["label_values"].items()
                 if names != set(re.findall(r"\{(\w+)\}", core.OBSERVED["labels"][code]["en"]))}
        self.assertEqual(wrong, {}, "a label given other values than its text takes")

    def test_verdicts_and_limits_have_their_text(self):
        groups = campaign.guide()["groups"]
        missing = [f"{group}.{key}" for group, key in sorted(self.code["pairs"])
                   if key not in groups.get(group, {}).get("checks", {})]
        self.assertEqual(missing, [], "a verdict or a limit whose group has no text for it")

    def test_what_a_failure_grants_exists(self):
        self.assertLessEqual(self.code["grants"] | self.grants, core.CATALOGUE.capabilities)
        self.assertEqual(self.on_limit, set(), "a limit rule that grants: the runner attaches nothing")

    def test_a_granting_failure_says_how_well_it_is_proven(self):
        unproven = {code: core.OBSERVED["observations"].get(code, {}).get("proof", "not written")
                    for code in sorted(self.code["granting"] | self.granting)
                    if core.OBSERVED["observations"].get(code, {}).get("proof") not in ("proven", "signal")}
        self.assertEqual(unproven, {}, "a failure that grants a capability, without its level of proof")

    def test_each_link_of_a_chain_can_be_granted_by_its_group(self):
        dead = []
        for chain in core.CATALOGUE.chains:
            for link in chain["links"]:
                under = [group for group in self.by_group
                         if group == link["by"] or group.startswith(link["by"] + ".")]
                if not any(link["cap"] in self.by_group[group] for group in under):
                    dead.append(f"{chain['id']}: {link['by']} never grants {link['cap']}")
        self.assertEqual(dead, [], "a link of a chain no check of its group can open")

    def test_facts_notes_and_reasons_have_words(self):
        wanted = {f"fact.{code}" for code in self.code["facts"]}
        wanted |= {f"note.{code}" for code in self.code["notes"]}
        wanted |= {f"reason.{code}" for code in self.code["reasons"]}
        wanted |= {f"advisor.{code}" for code in advisor.FAILURES}
        missing = {language: sorted(wanted - keys) for language, keys in self.keys.items() if wanted - keys}
        self.assertEqual(missing, {}, "codes the console has no words for")

    def test_the_model_answers_in_a_closed_list(self):
        for reason in advisor.REASONS:
            kept, _ = advisor.read_answer(f'{{"play": [{{"check": "x", "reason": "{reason}"}}]}}', {"x"})
            self.assertEqual(kept, [{"check": "x", "reason": reason}])
        kept, _ = advisor.read_answer('{"play": [{"check": "x", "reason": "because"}]}', {"x"})
        self.assertEqual(kept, [{"check": "x", "reason": "unspecified"}])


class Replay(unittest.TestCase):
    """A failure that is proven or a signal names the exchanges to play again."""

    def test_each_such_failure_is_written_with_its_exchanges(self):
        observations = core.OBSERVED["observations"]
        missing = []
        for name, (tree, _) in sources().items():
            for node, names in calls(tree):
                if not (isinstance(node.func, ast.Name) and node.func.id == "seen" and node.args):
                    continue
                code = literal(node.args[0], names)
                if observations.get(code, {}).get("proof") not in ("proven", "signal"):
                    continue
                # Written with pair(...), unpacked: the control, the attack and the variant the check has.
                unpacked = [kw for kw in node.keywords if kw.arg is None]
                if not unpacked and "attack" not in {kw.arg for kw in node.keywords}:
                    missing.append(f"{name}:{node.lineno} {code}")
        self.assertEqual([], missing)

    def test_the_names_of_the_pair_are_of_the_closed_list(self):
        self.assertLessEqual({"control", "attack", "variant"}, set(core.OBSERVED["values"]))
        for label in ("EXCHANGE", "PAYLOAD"):
            self.assertIn(label, core.OBSERVED["labels"])


class Measured(unittest.TestCase):
    """What measure.py counted feeds the level of proof: proven is a level a check keeps by its counts."""

    def setUp(self):
        self.kept = core.read_json(os.path.join(HERE, "engine", "measured.json"))

    def test_a_check_that_was_wrong_once_proves_nothing(self):
        observations = core.OBSERVED["observations"]
        wrong = []
        for name, rate in self.kept["rates"].items():
            if rate["total"]["false"]:
                wrong += [f"{name} {code}" for code in rate["codes"] if observations[code].get("proof") == "proven"]
        self.assertEqual([], wrong, "a check that failed where nothing was open: its codes are a signal at most")

    def test_every_rate_is_written_from_its_counts(self):
        for name, rate in self.kept["rates"].items():
            total = rate["total"]
            self.assertEqual(total, {o: sum(by[o] for by in self.kept["checks"][name].values()) for o in total}, name)
            closed, opened = total["false"] + total["quiet"], total["hit"] + total["miss"]
            self.assertEqual(round(total["false"] / closed, 4) if closed else None, rate["falseRate"], name)
            self.assertEqual(round(total["miss"] / opened, 4) if opened else None, rate["missRate"], name)
            for code in rate["codes"]:
                self.assertIn(code, core.OBSERVED["observations"], name)

    def test_a_proven_code_was_seen_failing_where_its_weakness_is_open(self):
        # Every code a check of the practice target failed with, declared proven, was a hit at least once.
        proven = {code for code, text in core.OBSERVED["observations"].items() if text.get("proof") == "proven"}
        seen = {code for rate in self.kept["rates"].values() if rate["total"]["hit"] for code in rate["codes"]}
        never = {code for rate in self.kept["rates"].values() for code in rate["codes"]} & proven - seen
        self.assertEqual(set(), never)


if __name__ == "__main__":
    unittest.main(verbosity=2)
