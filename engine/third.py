"""Plays a full campaign on third-party targets, to check the engine on real products.

Each target of lab/third.json is a real product with a known weakness. Here the engine meets the
product itself: one container at a time, bound to this machine only, removed after. For each target the
engine plays every layer, and the run is checked against lab/third.json:

    caught          a weakness the catalogue covers, with the group that should fail. found or missed.
    outOfCatalogue  a weakness the product also has and the engine does not test. stated, not hidden.
    extra           a failure the engine raised that the target did not declare. shown, to be read.

What was seen is written by third.py --write to engine/lab/third-results.json. The tool tries no
password and sends no code: it reads what the product answers, nothing more.

Run: python3 third.py [--write] [--only apache,tomcat,...]
Needs Docker, and the images of lab/third.json already pulled: nothing is downloaded here.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import campaign  # noqa: E402
from engine import core  # noqa: E402

LAB = os.path.join(HERE, "lab", "third.json")
RESULTS = os.path.join(HERE, "lab", "third-results.json")
HOST_PORT = 18790                       # the port of this machine each target is bound to, on 127.0.0.1 only
READY_SECONDS = 150
LAYERS = list(campaign.LAYERS)          # every layer the engine knows, so a full campaign is played


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True)


def fetch(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as answer:
            return answer.status
    except urllib.error.HTTPError as error:
        return error.code
    except (OSError, ValueError):
        return 0


def started(target):
    """Starts one target with its env and its read-only mounts. Returns the container id, or None with why."""
    if docker("image", "inspect", target["image"]).returncode != 0:
        return None, "image not pulled"
    args = ["run", "-d", "--rm", "-p", f"127.0.0.1:{HOST_PORT}:{target['port']}"]
    for name, value in target.get("env", {}).items():
        args += ["-e", f"{name}={value}"]
    for mount in target.get("mounts", []):
        args += ["-v", f"{os.path.join(HERE, mount['from'])}:{mount['to']}:ro"]
    run = docker(*args, target["image"])
    if run.returncode != 0:
        return None, run.stderr.strip().splitlines()[-1][:160] if run.stderr.strip() else "not started"
    return run.stdout.strip(), ""


def ready(base, target):
    until = time.monotonic() + READY_SECONDS
    while time.monotonic() < until:
        if 0 < fetch(base + target["ready"]) < 500:
            return True
        time.sleep(2)
    return False


def judge(base, target, catalogue, guide):
    """Plays every layer on the target. Returns the failures, by (group, check text)."""
    declared = {"id": "tthird", "name": target["name"], "environment": "test", "authorized": True, "authorizationRef": "lab",
                "apiBase": base, "stack": target["stack"], "maxRate": "20"}
    services = target.get("services")
    if services:
        declared["services"] = [{**service, "url": base} for service in services]
    run = core.Run(declared, catalogue, guide, LAYERS)
    run.play("discover", say=lambda text: None)           # the banner and the errors are read here
    run.play("checks", say=lambda text: None)
    result = run.result("self")
    failed = [{"group": v["finding"], "name": v["name"], "proof": v.get("proof", ""), "code": (v.get("observed") or {}).get("code")}
              for v in result["verdicts"] if not v["ok"]]
    return failed, result["coverage"]


def check(target, failed, guide):
    """What the target declared against what the engine raised."""
    raised = {(v["group"], v["name"]) for v in failed}
    caught = []
    for want in target["caught"]:
        text = guide["groups"][want["group"]]["checks"][want["key"]]["en"]
        hit = next((v for v in failed if v["group"] == want["group"] and v["name"] == text), None)
        caught.append({"group": want["group"], "key": want["key"], "weakness": want["weakness"],
                       "found": hit is not None, "proof": (hit or {}).get("proof", ""), "code": (hit or {}).get("code")})
    declared = {(want["group"], guide["groups"][want["group"]]["checks"][want["key"]]["en"]) for want in target["caught"]}
    extra = [{"group": v["group"], "name": v["name"], "proof": v["proof"], "code": v["code"]}
             for v in failed if (v["group"], v["name"]) not in declared]
    return caught, extra


def play(only):
    lab = core.read_json(LAB)
    if docker("info").returncode != 0:
        raise SystemExit("Docker does not answer: the third-party targets need it.")
    catalogue, guide, base = campaign.catalogue(), campaign.guide(), f"http://127.0.0.1:{HOST_PORT}"
    rows = []
    for target in lab["targets"]:
        if only and target["product"] not in only:
            continue
        row = {"name": target["name"], "product": target["product"], "image": target["image"]}
        container, problem = started(target)
        if container is None:
            rows.append({**row, "played": False, "why": problem})
            continue
        try:
            if not ready(base, target):
                rows.append({**row, "played": False, "why": "did not answer in time"})
                continue
            digest = docker("image", "inspect", "--format", "{{index .RepoDigests 0}}", target["image"]).stdout.strip()
            failed, coverage = judge(base, target, catalogue, guide)
            caught, extra = check(target, failed, guide)
            rows.append({**row, "played": True, "digest": digest.split("@")[-1][:19], "coverage": coverage,
                         "caught": caught, "extra": extra, "outOfCatalogue": target.get("outOfCatalogue", [])})
        finally:
            docker("stop", "-t", "2", container)           # the container this script started, and no other
            time.sleep(1)
    return {"played": time.strftime("%Y-%m-%d"), "targets": rows, "manual": lab.get("manual", [])}


def show(found):
    for row in found["targets"]:
        print(f"\n{row['name']}  ({row['image']})")
        if not row["played"]:
            print(f"  not played: {row['why']}")
            continue
        cov = row["coverage"]
        print(f"  coverage: {cov['played']} of {cov['applicable']} applicable checks played")
        for item in row["caught"]:
            mark = f"found ({item['proof']})" if item["found"] else "MISSED"
            print(f"  [{mark:<16}] {item['group']}/{item['key']}: {item['weakness']}")
        for item in row["extra"]:
            print(f"  [also ({item['proof'] or 'present'})] {item['group']} {item['name']}")
        for item in row["outOfCatalogue"]:
            print(f"  [out of catalogue] {item['weakness']} ({item['why']})")
    for one in found["manual"]:
        print(f"\n{one['name']}  (run by hand, see engine/README.md)")


def main():
    args = sys.argv[1:]
    only = set()
    if "--only" in args:
        only = set(args[args.index("--only") + 1].split(","))
    found = play(only)
    show(found)
    if "--write" in args:
        with open(RESULTS, "w", encoding="utf-8") as f:
            json.dump(found, f, indent=1, ensure_ascii=False)
            f.write("\n")
        print(f"\nKept in {os.path.relpath(RESULTS, HERE)}")


if __name__ == "__main__":
    main()
