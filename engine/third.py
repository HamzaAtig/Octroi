"""Plays a full campaign on third-party targets, to check the engine on real products.

Each target of lab/third.json is a real product with a known weakness. Here the engine meets the
product itself: one container at a time, bound to this machine only, removed after. For each target the
engine plays every layer, and the run is checked against lab/third.json:

    caught          a weakness the catalogue covers, with the group that should fail. found or missed.
    outOfCatalogue  a weakness the product also has and the engine does not test. stated, not hidden.
    extra           a failure the engine raised that the target did not declare. shown, to be read.

What was seen is written by third.py --write to engine/lab/third-results.json. The tool tries no
password and sends no code: it reads what the product answers, nothing more.

A target that listens over https only (scheme: https) is read over https. Its certificate is the one
the product made for itself at start: the bench reads it once and declares it as the authority of the
target (caRef), the way a person declares a private authority. The engine then verifies it like any other.

Run: python3 third.py [--write] [--only apache,tomcat,...]
Needs Docker, and the images of lab/third.json already pulled: nothing is downloaded here.
"""
import json
import os
import ssl
import subprocess
import sys
import tempfile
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
    # Only to know that a container of this bench is up, on this machine: the certificate it made for
    # itself is not judged here. The engine judges it, with the authority declared to it.
    unjudged = ssl.create_default_context()
    unjudged.check_hostname, unjudged.verify_mode = False, ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=unjudged))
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
    run = docker(*args, target["image"], *target.get("cmd", []))
    if run.returncode != 0:
        return None, run.stderr.strip().splitlines()[-1][:160] if run.stderr.strip() else "not started"
    return run.stdout.strip(), ""


def answers(url, status=None):
    """Waits until the address answers at all (any status under 500), or with the status asked for, when
    a product serves its pages some time after its port opens. False if it never does in time."""
    until = time.monotonic() + READY_SECONDS
    while time.monotonic() < until:
        got = fetch(url)
        if got == status or (status is None and 0 < got < 500):
            return True
        time.sleep(2)
    return False


def shown_certificate(port):
    """The certificate the target shows, kept in a file while the run lasts. Returns the path, or ""."""
    try:
        pem = ssl.get_server_certificate(("127.0.0.1", port), timeout=10)
    except (OSError, ValueError):
        return ""
    handle, path = tempfile.mkstemp(suffix=".pem")
    with os.fdopen(handle, "w", encoding="utf-8") as f:
        f.write(pem)
    return path


def token_from(base, request):
    """Asks the target for a bearer token with a form POST, the way a client would. Returns it, or ""."""
    import urllib.parse
    data = urllib.parse.urlencode(request["form"]).encode()
    req = urllib.request.Request(base + request["path"], data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as answer:
            return json.loads(answer.read()).get(request["field"], "")
    except (OSError, ValueError):
        return ""


def composed(path, *args):
    return subprocess.run(["docker", "compose", "-f", os.path.join(HERE, path, "docker-compose.yml"), *args],
                          capture_output=True, text=True)


def judge(base, services, stack, name, catalogue, guide, extra=None):
    """Plays every layer at base, with the services declared. Returns the failures, by (group, check text)."""
    declared = {"id": "tthird", "name": name, "environment": "test", "authorized": True, "authorizationRef": "lab",
                "apiBase": base, "stack": stack, "maxRate": "20", **(extra or {})}
    if services:
        declared["services"] = services
    run = core.Run(declared, catalogue, guide, LAYERS)
    run.play("discover", say=lambda text: None)           # the banner and the errors are read here
    run.play("checks", say=lambda text: None)
    result = run.result("self")
    failed = [{"group": v["finding"], "name": v["name"], "proof": v.get("proof", ""), "code": (v.get("observed") or {}).get("code")}
              for v in result["verdicts"] if not v["ok"]]
    return failed, result["coverage"]


CONFIDENT = ("signal", "proven", "declared")        # a failure at one of these says a real weakness; present is an observation


def check(target, failed, guide):
    """What the target declared against what the engine raised."""
    caught = []
    for want in target.get("caught", []):
        text = guide["groups"][want["group"]]["checks"][want["key"]]["en"]
        hit = next((v for v in failed if v["group"] == want["group"] and v["name"] == text), None)
        caught.append({"group": want["group"], "key": want["key"], "weakness": want["weakness"],
                       "found": hit is not None, "proof": (hit or {}).get("proof", ""), "code": (hit or {}).get("code")})
    declared = {(want["group"], guide["groups"][want["group"]]["checks"][want["key"]]["en"]) for want in target.get("caught", [])}
    extra = [{"group": v["group"], "name": v["name"], "proof": v["proof"], "code": v["code"]}
             for v in failed if (v["group"], v["name"]) not in declared]
    return caught, extra


def play(only):
    lab = core.read_json(LAB)
    if docker("info").returncode != 0:
        raise SystemExit("Docker does not answer: the third-party targets need it.")
    catalogue, guide = campaign.catalogue(), campaign.guide()
    rows = []
    for target in lab["targets"]:
        if only and target["product"] not in only:
            continue
        compose = target.get("compose")
        row = {"name": target["name"], "product": target["product"], "image": target.get("image") or f"compose: {compose}"}
        if compose:
            if composed(compose, "up", "-d").returncode != 0:
                rows.append({**row, "played": False, "why": "compose did not start"})
                continue
            base, services = target["base"], target.get("services", [])
        else:
            container, problem = started(target)
            if container is None:
                rows.append({**row, "played": False, "why": problem})
                continue
            base = f"{target.get('scheme', 'http')}://127.0.0.1:{HOST_PORT}"
            services = [{**service, "url": base} for service in target.get("services", [])]
        keep, shown = None, ""
        try:
            waits = [service["url"] for service in services]
            if not answers(base + target["ready"], target.get("readyStatus")) or not all(answers(url) for url in waits):
                rows.append({**row, "played": False, "why": "did not answer in time"})     # the front, and every backend, before judging
                continue
            declare = dict(target.get("declare", {}))
            if base.startswith("https") and not compose:
                shown = shown_certificate(HOST_PORT)
                if not shown:
                    rows.append({**row, "played": False, "why": "could not read its certificate"})
                    continue
                declare["caRef"] = f"file:{shown}"
            if target.get("tokenRequest"):
                token = token_from(base, target["tokenRequest"])
                if not token:
                    rows.append({**row, "played": False, "why": "could not get a token"})
                    continue
                handle, keep = tempfile.mkstemp(suffix=".token")       # a test token, on disk only while the run lasts
                with os.fdopen(handle, "w", encoding="utf-8") as f:
                    f.write(token)
                declare["accounts"] = [{"name": "lab admin", "role": "user", "tenant": "", "secretRef": f"file:{keep}"}]
            failed, coverage = judge(base, services, target["stack"], target["name"], catalogue, guide, declare)
            caught, extra = check(target, failed, guide)
            clean = target.get("expect") == "clean"
            falsePositives = [v for v in extra if v["proof"] in CONFIDENT] if clean else []
            rows.append({**row, "played": True, "expect": target.get("expect"), "coverage": coverage,
                         "caught": caught, "extra": extra, "falsePositives": falsePositives,
                         "outOfCatalogue": target.get("outOfCatalogue", [])})
        finally:
            for left in (keep, shown):
                if left and os.path.exists(left):
                    os.remove(left)                        # the test token and the certificate never outlive the run
            if compose:
                composed(compose, "down", "-t", "2")       # the containers this script started, and no others
            else:
                docker("stop", "-t", "2", container)       # the container this script started, and no other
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
        if row.get("expect") == "clean":
            fp = row["falsePositives"]
            print(f"  [{'CLEAN' if not fp else 'FALSE POSITIVE':<16}] {len(fp)} confident failure(s) where nothing is open")
            for item in row["caught"]:                      # what the hardened configuration keeps, and says it keeps
                mark = f"kept ({item['proof']})" if item["found"] else "MISSED"
                print(f"  [{mark:<16}] {item['group']}/{item['key']}: {item['weakness']}")
            for item in fp:
                print(f"      -> {item['group']} {item['name']} ({item['proof']})")
            for item in row["extra"]:
                if item["proof"] not in CONFIDENT:
                    print(f"  [observed (present)] {item['group']} {item['name']}")
            continue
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
