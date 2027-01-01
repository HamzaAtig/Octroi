"""Plays the product signatures of the packs on real instances of the products.

The paths and the words a pack looks for come from the documentation of each product. Here they meet
the product itself: one container at a time, bound to this machine only, removed after. Each instance
of lab/real.json is played in the setting it names:

    open    the product answers with no credential asked: its check must fail
    keyed   the product asks for its own key or password: its check must hold

What was seen is kept by measure.py --real --write in engine/measured.json.

Run: python3 measure.py --real [--write]
Needs Docker, and the images of lab/real.json already pulled: nothing is downloaded here.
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

LAB = os.path.join(HERE, "lab", "real.json")
HOST_PORT = 18790                       # the port of this machine each instance is bound to, on 127.0.0.1 only
READY_SECONDS = 120


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True)


def fetch(url):
    """A plain read with no credential: the status and the body, (0, "") when nothing answers."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as answer:
            return answer.status, answer.read(20000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(20000).decode("utf-8", "replace")
    except (OSError, ValueError):
        return 0, ""


def field(body, path):
    """A field of a JSON body, by its dotted path. The whole body, trimmed, when no field is named."""
    try:
        value = json.loads(body)
    except ValueError:
        return body.strip().strip('"')[:40]
    for part in (path or "").split("."):
        if part:
            value = value.get(part) if isinstance(value, dict) else None
    return str(value)[:40] if value is not None else ""


def started(instance):
    """Starts one instance. Returns the id of its container, or None with why."""
    if docker("image", "inspect", instance["image"]).returncode != 0:
        return None, "image not pulled"
    env = [part for name, value in instance["env"].items() for part in ("-e", f"{name}={value}")]
    run = docker("run", "-d", "--rm", "-p", f"127.0.0.1:{HOST_PORT}:{instance['port']}", *env, instance["image"])
    if run.returncode != 0:
        return None, run.stderr.strip().splitlines()[-1][:160] if run.stderr.strip() else "not started"
    return run.stdout.strip(), ""


def ready(base, instance):
    """Waits until the instance answers at all. A keyed instance answers its ready path with a refusal."""
    until = time.monotonic() + READY_SECONDS
    while time.monotonic() < until:
        status, _ = fetch(base + instance["ready"])
        if status and status < 500:
            return True
        time.sleep(2)
    return False


def judge(base, instance, catalogue, guide):
    """The check of the instance, played by the engine on its address. Returns what it said."""
    target = {"id": "treal", "name": f"{instance['product']} ({instance['setting']})", "environment": "test", "authorized": True,
              "authorizationRef": "lab", "apiBase": base, "stack": [instance["product"]], "maxRate": "20",
              "services": [{"kind": instance["kind"], "url": base}]}
    run = core.Run(target, catalogue, guide, [instance["layer"]])
    run.play("checks", only={instance["check"]}, say=lambda text: None)
    result = run.result("self")
    rows = [v for v in result["verdicts"]]
    said = "unsettled" if not rows else "held" if all(v["ok"] for v in rows) else "failed"
    seen = next((v["observed"] for v in rows if not v["ok"]), None)
    paths = [[record["url"][len(base):] or "/", record["status"]] for record in result["evidence"]]
    return said, paths, (seen or {}).get("code"), [limit["observed"]["code"] for limit in result["limits"] if limit.get("observed")]


def play():
    """Every instance of the lab, one at a time. Returns what the engine said of each."""
    lab = core.read_json(LAB)
    if docker("info").returncode != 0:
        raise SystemExit("Docker does not answer: the real instances need it.")
    catalogue, guide, base, rows = campaign.catalogue(), campaign.guide(), f"http://127.0.0.1:{HOST_PORT}", []
    for instance in lab["instances"]:
        row = {"product": instance["product"], "setting": instance["setting"], "image": instance["image"], "check": instance["check"],
               "expect": instance["expect"]}
        container, problem = started(instance)
        if container is None:
            rows.append({**row, "said": "not played", "why": problem})
            continue
        try:
            if not ready(base, instance):
                rows.append({**row, "said": "not played", "why": "did not answer in time"})
                continue
            digest = docker("image", "inspect", "--format", "{{index .RepoDigests 0}}", instance["image"]).stdout.strip()
            version = field(fetch(base + instance["version"]["path"])[1], instance["version"]["field"]) if instance["version"] else ""
            said, paths, code, limits = judge(base, instance, catalogue, guide)
            rows.append({**row, "digest": digest.split("@")[-1][:19], "version": version, "said": said, "right": said == instance["expect"],
                         "read": paths, "observed": code, "limits": limits})
        finally:
            docker("stop", "-t", "2", container)           # the container this script started, and no other
            time.sleep(1)
    return {"played": time.strftime("%Y-%m-%d"), "instances": rows, "notPlayed": lab["notPlayed"]}


def show(found):
    print(f"{'product':<15}{'setting':<8}{'version':<12}{'expected':<10}{'said':<12}read")
    for row in found["instances"]:
        read = ", ".join(f"{path} {status}" for path, status in row.get("read", [])) or row.get("why", "")
        mark = "" if row.get("right", False) else "   <-- not as expected"
        print(f"{row['product']:<15}{row['setting']:<8}{row.get('version', ''):<12}{row['expect']:<10}{row['said']:<12}{read}{mark}")
    print("\nNot played:")
    for row in found["notPlayed"]:
        print(f"  {row['product']} {row.get('setting', '')}: {row['why']}")
