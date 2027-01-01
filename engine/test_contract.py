"""The contract between the packs, the campaign and the console, checked without a target.

    python3 test_contract.py

What is checked here is what no single side can see alone: a need a pack names must have words in
the console, the plan a person confirms must hold the offer beside the proposal, and what a check
says it saw must read in both languages with the same values.
"""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest

import campaign

HERE = os.path.dirname(os.path.abspath(__file__))
# Needs the console names otherwise than by a need.* message: a field of the target, or an address.
NAMED_IN_CONSOLE = {"base", "root", "injection_points", "injection_payloads",
                    "tenant_token", "other_tenant", "admin_token"}
# How well a failure is demonstrated: the closed list, as the pages name it (ProofLevel in types.ts).
PROOFS = ("proven", "signal", "declared", "present")


def target(**over):
    base = {"id": "contract", "name": "Contract", "environment": "test", "authorized": True,
            "apiBase": "http://127.0.0.1:9", "appUrls": "", "stack": [], "accounts": [],
            "partners": [], "services": [], "destructive": False}
    return {**base, **over}


def entries():
    return {entry["id"]: entry for entry in campaign.core.CHECKS}


class Preview(unittest.TestCase):
    def test_optional_is_carried(self):
        rows = campaign.preview(target())["checks"]
        self.assertTrue(rows)
        for row in rows:
            self.assertIs(row["optional"], entries()[row["check"]]["optional"], row["check"])
        # The catalogue may hold no optional check today: mark one, the preview must carry it.
        entry = entries()[rows[0]["check"]]
        was = entry["optional"]
        entry["optional"] = True
        try:
            row = next(r for r in campaign.preview(target())["checks"] if r["check"] == entry["id"])
            self.assertIs(row["optional"], True)
        finally:
            entry["optional"] = was

    def test_every_need_has_words(self):
        with open(os.path.join(HERE, "web", "src", "lib", "messages.ts"), encoding="utf-8") as f:
            keys = set(re.findall(r'^\s*"([a-z0-9_.]+)":', f.read(), re.M))
        services = {service["id"] for service in campaign.catalogue().get("services", [])}
        needs = {need for entry in campaign.core.CHECKS for need in entry["needs"]}
        for need in sorted(needs - services - NAMED_IN_CONSOLE):
            self.assertIn(f"need.{need}", keys, f"the console has no words for the need {need}")


class HumanPlan(unittest.TestCase):
    def run_with_every_need(self):
        run = campaign.core.Run(target(), campaign.catalogue(), campaign.guide(), list(campaign.LAYERS))
        for entry in campaign.core.CHECKS:
            for need in entry["needs"]:
                run.known[need] = run.known.get(need) or "x"
        return run

    def test_offer_is_beside_the_proposal(self):
        run = self.run_with_every_need()
        proposed = {row["check"] for row in campaign.candidates(run)}
        offered = campaign.offer(run)
        self.assertTrue(proposed)
        self.assertTrue(offered)
        for row in offered:
            self.assertNotIn(row["check"], proposed)
            entry = entries()[row["check"]]
            self.assertEqual(row["aside"], "optional" if entry["optional"] else "not_in_context", row["check"])
        for check in proposed:
            self.assertFalse(entries()[check]["optional"], check)
        # The catalogue may hold no optional check today: mark a proposed one, it moves to the offer.
        entry = entries()[next(iter(proposed))]
        entry["optional"] = True
        try:
            self.assertNotIn(entry["id"], {row["check"] for row in campaign.candidates(run)})
            aside = {row["check"]: row["aside"] for row in campaign.offer(run)}
            self.assertEqual(aside.get(entry["id"]), "optional")
        finally:
            entry["optional"] = False

    def test_a_person_may_add_from_the_offer(self):
        run = self.run_with_every_need()
        proposed = campaign.candidates(run)[0]["check"]
        offered = campaign.offer(run)[0]["check"]
        answer = json.dumps({"checks": [proposed, offered, "no.such.check"]})
        with tempfile.TemporaryDirectory() as folder:
            stdin, sys.stdin = sys.stdin, io.StringIO(answer)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    only = campaign.wait_for_plan(run, folder, lambda text: None)
            finally:
                sys.stdin = stdin
            self.assertFalse(os.path.exists(os.path.join(folder, "pending-plan.json")))
        self.assertIn(proposed, only)
        self.assertIn(offered, only)
        self.assertNotIn("no.such.check", only)
        self.assertEqual(run.forced.get(offered), "human")
        decision = run.decisions[-1]
        self.assertEqual((decision["chosen"], decision["added"]), (1, 1))


class Observed(unittest.TestCase):
    def test_both_languages_say_the_same(self):
        for part in ("observations", "values", "labels"):
            for code, text in campaign.core.OBSERVED[part].items():
                self.assertTrue(text["en"].strip(), f"{part}.{code} has no English")
                self.assertTrue(text["fr"].strip(), f"{part}.{code} has no French")
                self.assertEqual(set(re.findall(r"\{(\w+)\}", text["en"])),
                                 set(re.findall(r"\{(\w+)\}", text["fr"])), f"{part}.{code}")
                if "proof" in text:
                    self.assertIn(text["proof"], PROOFS, f"{part}.{code}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
