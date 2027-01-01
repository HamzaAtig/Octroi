"""Compares the Go engine with this one, on the practice target of this machine.

    python3 -I parity.py [-v]

Both engines read the same packs and play the same target, one after the other. What they write is
compared check by check: the plan, the verdicts, what was seen (code and values), the limits, what a
failure grants, the facts, the notes, and each exchange a verdict shows as its proof.

The port goes on check by check. A check the Go engine does not play yet is named in its plan
(not_ported): its group is left out of the comparison, and the count of such checks is printed, so
the list can only shrink. Nothing leaves this machine: the practice target listens on 127.0.0.1.

What is not compared, because it cannot be the same: the time an exchange took, the random address
the survey asks for, and the words each language uses for "nothing answered".
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import training  # noqa: E402
from engine import core  # noqa: E402

# The weaknesses of the layers the Go engine plays today.
PORTED_WEAK = ["banner", "stacktrace", "headers", "trace", "manager", "liberty-console", "liberty-connector", "metrics", "git", "env-file", "key-file", "actuator", "actuator-index", "config-server", "config-crypto",
               "boot-admin", "api-docs", "cors", "no-csp", "csp-weak", "sri-missing",
               "jquery-eol", "angularjs", "angular-old", "source-map", "dir-listing", "web-inf",
               "vectors-open", "model-open", "behind-open", "forwarded-host", "db-dump", "db-file", "db-console", "store-open"]
# The weaknesses of identity the ported checks read: each names its control, its attack and its variant.
IDENTITY_WEAK = ["admin-user", "admin-open", "tenant-open", "tenant-named", "head-open", "write-open", "path-slash", "null-token",
                 "audience", "lifetime", "no-audience", "small-key", "none-offered", "no-pkce", "errors"]
RANDOM = re.compile(r"([/-])[0-9a-f]{12,}\b")
FACTS = ("banner_", "error_", "decoy_", "library_")
EXCHANGE_ID = re.compile(r"\be\d+:(?= status \d+, \d+ bytes, sha256 )")
# The checks of kind code the Go engine plays today.
PLAYED_CODE = {"survey.banner", "survey.errors",
               "identity.entry", "identity.issuer", "identity.oidc.metadata", "identity.oidc.flows",
               "identity.jwt.hygiene", "identity.sso.audience", "identity.authz.admin", "identity.authz.tenant",
               "identity.entry.closed", "identity.entry.errors", "front.direct.route", "server.tls",
               "application.web.csp", "application.web.sri", "application.web.libraries", "application.web.maps",
               "application.web.listing"}
# The checks of kind code the Go engine does not play yet. A check that waits for what one of them finds
# cannot be compared either, so their groups are left out. The Go tests hold the same list (checks_test.go).
WAITS = {entry["id"] for entry in core.CHECKS if entry["kind"] == "code" and entry["id"] not in PLAYED_CODE}


class Practice:
    def __init__(self, weak, folder, adverse=(), **changes):
        self.practice, self.server = training.start(weak, adverse=adverse)
        files = {"user": self.practice.mint(), "other": self.practice.mint("bob", audience=training.OTHER),
                 "tenant": self.practice.mint("carol", tenant=training.OTHER_TENANT), "probes": training.practice_probes()}
        for name, value in files.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
                f.write(value)
        path = lambda name: os.path.join(folder, name)  # noqa: E731
        target = training.target_of(self.practice, path("user"), path("other"), path("tenant"), probes_file=path("probes"))
        target.update(changes)
        self.targets = path("targets.json")
        with open(self.targets, "w", encoding="utf-8") as f:
            json.dump([target], f)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def played(command, targets, results, options, choose=None):
    """One campaign of one engine. choose: what a person answers to the plan, from the plan itself."""
    process = subprocess.Popen([*command, targets, "tpractice", results, *options], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    plan = None
    for line in process.stdout:
        if line.startswith("== wait plan "):
            with open(line.split(" ", 3)[3].strip(), encoding="utf-8") as f:
                plan = json.load(f)
            process.stdin.write(json.dumps({"checks": choose(plan)}) + "\n")
            process.stdin.flush()
    process.stdin.close()
    code = process.wait()
    error = process.stderr.read().strip()
    files = sorted(name for name in os.listdir(results) if name.endswith("-campaign.json")) if os.path.isdir(results) else []
    result = core.read_json(os.path.join(results, files[-1])) if files and code == 0 else None
    return {"code": code, "error": error.split("\n")[-1] if error else "", "result": result, "plan": plan,
            "id": files[-1][:15] if files else None}


def exchange(record):
    silent = record["status"] == 0
    return {"method": record["method"], "url": RANDOM.sub(r"\1<random>", record["url"]), "note": record["note"], "sent": record["sent"],
            "sentBody": record["sentBody"], "status": record["status"], "headers": record["headers"],
            "body": "<no answer>" if silent else RANDOM.sub(r"\1<random>", record["body"])}


def view(result, groups):
    """What is compared of one result, for the groups both engines play."""
    proofs = {record["id"]: exchange(record) for record in result["evidence"]}

    def named(value):
        """An exchange a verdict names is compared as the exchange itself: the two engines number them apart,
        because one of them plays more checks."""
        if isinstance(value, list):
            return [named(one) for one in value]
        if isinstance(value, dict) and value.get("label") == "EXCHANGE":
            return {**value, "with": {**value["with"], "id": proofs[value["with"]["id"]]}}
        if isinstance(value, dict):
            return {key: named(one) for key, one in value.items()}
        return value

    def row(entry):
        out = {**entry, "evidence": [proofs[i] for i in entry["evidence"]]}
        if (out.get("observed") or {}).get("code") == "UNREACHABLE":
            out["detail"], out["observed"] = "<no answer>", {"code": "UNREACHABLE"}
        if "observed" in out:
            out["observed"] = named(out["observed"])
        if "detail" in out:
            out["detail"] = EXCHANGE_ID.sub("<exchange>:", out["detail"])
        return out
    return {"verdicts": [row(v) for v in result["verdicts"] if v["finding"] in groups],
            "limits": [row(v) for v in result["limits"] if v["finding"] in groups],
            "capabilities": [row(c) for c in result["capabilities"] if c["by"] in groups],
            "facts": [row(f) for f in result["facts"] if f["kind"].startswith(FACTS)],
            "notes": result["notes"], "layers": result["layers"], "steering": result["steering"], "target": result["target"],
            "profile": {**result["profile"], "rate": float(result["profile"]["rate"])},    # 50 and 50.0 are one rate
            "declared": result["stack"]["declared"], "retest": result.get("retest"), "retestOf": bool(result.get("retestOf"))}


def differences(mine, theirs, where=""):
    """The places two values differ, as short lines."""
    if type(mine) is not type(theirs):
        return [f"{where}: {json.dumps(mine)[:160]} != {json.dumps(theirs)[:160]}"]
    if isinstance(mine, dict):
        return [line for key in sorted(set(mine) | set(theirs))
                for line in (differences(mine[key], theirs[key], f"{where}.{key}") if key in mine and key in theirs
                             else [f"{where}.{key}: only in {'python' if key in mine else 'go'}"])]
    if isinstance(mine, list):
        if len(mine) != len(theirs):
            return [f"{where}: {len(mine)} entries in python, {len(theirs)} in go"]
        return [line for index, (a, b) in enumerate(zip(mine, theirs)) for line in differences(a, b, f"{where}[{index}]")]
    return [] if mine == theirs else [f"{where}: {json.dumps(mine)[:160]} != {json.dumps(theirs)[:160]}"]


def compare(python, go):
    """The differences between two campaigns, and how many checks were compared."""
    if python["code"] != go["code"]:
        return [f"exit code: python {python['code']} ({python['error']}), go {go['code']} ({go['error']})"], 0
    if python["code"] != 0:
        mine, theirs = python["error"].replace("The campaign does not start: ", ""), go["error"].replace("The campaign does not start: ", "")
        return ([] if mine == theirs else [f"refusal: python says {mine!r}, go says {theirs!r}"]), 0
    lines = []
    if (python["plan"] is None) != (go["plan"] is None):
        lines.append("the plan a person confirms: written by one engine only")
    waits = WAITS
    plans = [{row["check"]: row for row in engine["result"]["plan"] if row["check"] not in waits} for engine in (python, go)]
    lines += differences(plans[0], plans[1], "plan")
    groups = {entry["group"] for entry in core.CHECKS} - {entry["group"] for entry in core.CHECKS if entry["id"] in waits}
    lines += differences(view(python["result"], groups), view(go["result"], groups), "result")
    if go["plan"] is not None and python["plan"] is not None:
        # What was found by a check not ported is not in the plan of the Go engine yet: it may hold less, never more.
        keep = lambda plan: {**plan, "checks": [r for r in plan["checks"] if r["check"] not in waits],  # noqa: E731
                             "offer": [r for r in plan["offer"] if r["check"] not in waits],
                             "technologies": plan["technologies"]["declared"]}
        lines += differences(keep(python["plan"]), keep(go["plan"]), "pending plan")
        extra = set(go["plan"]["technologies"]["discovered"]) - set(python["plan"]["technologies"]["discovered"])
        lines += [f"pending plan: found by go only: {sorted(extra)}"] if extra else []
    return lines, len(plans[1]), len(waits)


def main():
    verbose = "-v" in sys.argv[1:]
    # One line per scenario, as it finishes, even when the output is redirected to a file or a pipe: a
    # third party watches the run advance instead of waiting minutes for a silent buffer to flush.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    work = tempfile.mkdtemp(prefix="octroi-parity-")
    binary = os.path.join(work, "octroi-engine")
    print("Parity plays every scenario with both engines and compares them. It takes a few minutes, and "
          "writes one line per scenario as each finishes.", flush=True)
    subprocess.run(["go", "build", "-o", binary, "./cmd/octroi-engine"], cwd=HERE, check=True)
    engines = {"python": [sys.executable, "-I", os.path.join(HERE, "campaign.py")], "go": [binary]}

    def some(plan):
        """A person keeps every other check of the plan, and adds the first two that were left aside.
        Among the checks both engines play: the Go engine does not offer a check it cannot play."""
        both = lambda rows: [row["check"] for row in rows if row["check"] not in WAITS]  # noqa: E731
        return both(plan["checks"])[::2] + both(plan["offer"])[:2]
    dead = f"http://127.0.0.1:{closed_port()}"
    scenarios = [
        ("hardened", [], {}, [], None),
        ("every weakness of the ported layers", PORTED_WEAK, {}, [], None),
        ("the weaknesses the ported checks of identity read", IDENTITY_WEAK, {}, [], None),
        ("a protected route that is open to all", ["open"], {}, [], None),
        ("the same, nothing declared: the survey fills the stack", PORTED_WEAK, {"stack": []}, [], None),
        ("two layers only", PORTED_WEAK, {}, ["--layers", "server,hosting"], None),
        ("a served file declared as a decoy", PORTED_WEAK, {"decoyPaths": "/.env\n/.git/HEAD"}, ["--layers", "server,hosting"], None),
        ("a person chooses", PORTED_WEAK, {"stack": ["tomcat"]}, ["--steering", "human"], some),
        ("a person answers nothing", [], {}, ["--steering", "human"], lambda plan: []),
        ("a target that does not answer", [], {"apiBase": dead, "services": [{"kind": "model", "url": dead + "/model"}]}, [], None),
        ("a target that does not answer, the server layer alone", [], {"apiBase": dead, "services": []}, ["--layers", "server"], None),
        ("an address outside what was declared", [], {"services": [{"kind": "model", "url": "http://127.0.0.1:1/model"}], "apiBase": "",
                                                  "hosts": "localhost", "appUrls": ""}, [], None),
        ("not authorized", [], {"authorized": False}, [], None),
        ("a production target", [], {"environment": "production"}, [], None),
        ("no address", [], {"apiBase": "", "appUrls": "", "issuer": "", "redirectUri": "", "services": []}, [], None),
        # The transport of the https address: one certificate a target, so one scenario a weakness.
        ("a deprecated protocol and an expired certificate", ["tls-legacy", "tls-expired"], {}, ["--layers", "server"], None),
        ("a certificate for another name", ["tls-wrong-name"], {}, ["--layers", "server"], None),
        ("a certificate with a weak key", ["tls-weak-key"], {}, ["--layers", "server"], None),
        ("a certificate signed with SHA-1", ["tls-sha1"], {}, ["--layers", "server"], None),
        ("a certificate signed by itself", ["tls-self-signed"], {}, ["--layers", "server"], None),
        ("an internal authority nobody declared", [], {"caRef": ""}, ["--layers", "server"], None),
        ("an authority file that is not there", [], {"caRef": "file:/nowhere/authority.pem"}, ["--layers", "server"], None),
        ("an authority given as a text", [], {"caRef": "authority.pem"}, ["--layers", "server"], None),
        ("the prudent profile, a declared window and a source", [], {"profile": "prudent", "maxRate": "", "maxRequests": "",
              "windowOpens": "2000-01-01T00:00:00Z", "windowCloses": "2099-01-01T00:00:00Z", "testSource": "198.51.100.10 (jump box)"},
              ["--layers", "server"], None),
        ("a window that is closed", [], {"windowCloses": "2000-01-01T00:00:00Z"}, ["--layers", "server"], None),
        ("an unknown steering falls back", [], {}, ["--steering", "nobody"], None),
        # The conditions of a real deployment: what the engine says behind each must be the same in both.
        # A body that changes with each request cannot be compared between two runs: it is not played here.
        ("refusals answered 200, their words declared", IDENTITY_WEAK, {"adverse": ["soft-refusal"]}, [], None),
        ("refusals answered 200, nothing declared", ["admin-open"], {"adverse": ["soft-refusal"], "assistantRefusals": ""}, [], None),
        ("any address answers 200", PORTED_WEAK, {"adverse": ["catch-all"]}, [], None),
        ("expired tokens of the test accounts", IDENTITY_WEAK, {"adverse": ["expired-tokens"]}, [], None),
        ("a front that stops the caller", PORTED_WEAK, {"adverse": ["waf"]}, ["--layers", "survey,hosting,server,front,database,model"], None),
    ]
    failures, compared, late = 0, 0, 0
    print(f"{len(scenarios)} scenarios to play.", flush=True)
    for index, (name, weak, changes, options, choose) in enumerate(scenarios):
        folder = os.path.join(work, f"s{index}")
        os.makedirs(folder)
        practice = Practice(weak, folder, **changes)
        try:
            runs = {}
            for engine, command in engines.items():
                practice.practice.requests = 0          # each engine meets the front as a new caller
                runs[engine] = played(command, practice.targets, os.path.join(folder, engine), options, choose)
            lines, checks, late = (*compare(runs["python"], runs["go"]), 0)[:3]
            if name.startswith("every weakness") and not lines:
                # The failures of this campaign, played again by each engine from its own result.
                again = {engine: played(command, practice.targets, os.path.join(folder, engine), ["--retest", runs[engine]["id"]])
                         for engine, command in engines.items()}
                more, _, _ = (*compare(again["python"], again["go"]), 0)[:3]
                lines += [f"retest {line}" for line in more]
        finally:
            practice.close()
        compared += checks
        failures += bool(lines)
        print(f"[{index + 1}/{len(scenarios)}] {'FAIL' if lines else 'OK  '}  {name}"
              + (f"  ({checks} checks compared)" if checks else "  (refused by both)"))
        for line in lines[:None if verbose else 12]:
            print(f"        {line}")
    print(f"\n{len(scenarios) - failures} of {len(scenarios)} scenarios the same, {compared} checks compared. "
          f"{late} checks of the catalogue are not played by the Go engine yet.")
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
