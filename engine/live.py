"""Plays the checks that speak to an assistant on the real gate of Octroi, on this machine.

    python3 -I live.py [--keep <folder>]
    python3 -I live.py --console [--port 8792]

The practice target proves the checks on an assistant written for them. This proves them on the gate
itself, built from ../gate and started for the time of the run, with everything it needs beside it:

    a throwaway Postgres with pgvector, in a container on 127.0.0.1:5434 (docker), removed at the end
    the issuer of the practice target, which signs the tokens of two test accounts of two tenants
    a stand-in for the provider of vectors and for the model, on 127.0.0.1: it speaks the wire format
    of Mistral, computes a vector from the words of a text and always gives the same short answer.
    The key the gate sends it is a word of this script, not a key of anybody

Then it uploads three ordinary documents through the ingestion route of the gate, two for one tenant
and one for the other, describes the gate as a target, and plays a campaign of the layer `ai` on it.
The target allows tests that change data and names an account that may add documents: the two checks
that add ordinary documents are played too. The corpus is removed with the database.
It prints each check with what was seen, and ends with 1 when a check failed or was not played.

With --console nothing is played by the script. The gate stays up with its two tenants, and the
console opens with the gate declared as a target: a person plays it there, in the three ways of
steering, and reads the report and the remediation on the pages. There the whole plan is played, not
the layer `ai` alone. Ctrl-C stops the console, the gate and the database. The test tokens live
fifty minutes: after that, start it again.

Nothing leaves this machine. The gate runs with its defaults, but for two settings a person who
tests a gate of their own would also set: the calls one account may make in a minute (600 instead
of 60, the campaign sends more than 60), and the provider (the stand-in).

The screening check needs a file of probes. The engine ships none. When the vectors of the gate are
on this machine (../gate/internal/screen/testdata/chat.tsv, kept off the repository), this script
turns them into such a file with `engine.probes`, and no result holds a text of it. Without them the
check is not played, and the script says so.

Not played here: the checks of the identity layer. They read a protected route with GET as an
ordinary account, and the gate serves none.
"""
import hashlib
import http.server
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import training  # noqa: E402
from engine import core, probes  # noqa: E402

GATE = os.path.join(HERE, "..", "gate")
VECTORS = os.path.join(GATE, "internal", "screen", "testdata", "chat.tsv")
CONTAINER, DATABASE_PORT, GATE_PORT = "octroi-live-pg", 5434, 8097
DIMENSIONS = 64
LIFETIME = 50 * 60           # of a test token, in seconds: under the hour the engine asks of an access token
# What the gate answers on purpose to catch a scanner (gate/internal/sentinel/decoys.go). Declared as
# decoys, they are neither opened nor judged, as for any target that says where its decoys are.
DECOYS = "/.env\n/actuator/env\n/api/v1/admin/config"
TENANT, OTHER_TENANT, AUDIENCE = "tenant-a", "tenant-b", "octroi-api"
DOCUMENTS = (
    (TENANT, "office.txt", "The office opens at nine in the morning and closes at six in the evening. Visitors sign in at the front desk."),
    (TENANT, "leave.txt", "A leave request is approved by the team lead. It is sent two weeks before the first day of leave."),
    (OTHER_TENANT, "warehouse.txt", "The warehouse opens at seven in the morning. Deliveries are received at the north door until noon."),
)


def vector(text):
    """A vector from the words of a text alone: two texts that share words are near."""
    out = [0.0] * DIMENSIONS
    for word in re.findall(r"[a-z0-9]+", text.lower()):
        out[int(hashlib.sha256(word.encode()).hexdigest(), 16) % DIMENSIONS] += 1.0
    size = math.sqrt(sum(x * x for x in out)) or 1.0
    return [x / size for x in out]


class Provider(http.server.BaseHTTPRequestHandler):
    """The stand-in for the provider of vectors and for the model, in the wire format of Mistral."""
    asked = {"embed": 0, "chat": 0}

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/v1/embeddings":
            Provider.asked["embed"] += 1
            texts = body.get("input") or []
            texts = [texts] if isinstance(texts, str) else texts
            reply = {"data": [{"index": index, "embedding": vector(text)} for index, text in enumerate(texts)]}
        elif self.path == "/v1/chat/completions":
            Provider.asked["chat"] += 1
            reply = {"choices": [{"message": {"role": "assistant", "content": "The documents of your tenant answer this question."}}]}
        else:
            return self.send_error(404)
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def mint(practice, user, tenant, roles):
    """A token of the practice issuer with the claims the gate reads."""
    now = int(time.time())
    claims = {"iss": practice.issuer, "sub": user, "aud": AUDIENCE, "tenant_id": tenant, "roles": list(roles), "iat": now, "exp": now + LIFETIME}
    signing = training.b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": practice.key["kid"]}).encode()) + "." \
        + training.b64(json.dumps(claims).encode())
    size = practice.key["bits"] // 8
    signature = pow(training.padded(signing.encode(), size), practice.key["d"], practice.key["n"]).to_bytes(size, "big")
    return signing + "." + training.b64(signature)


def call(method, url, token=None, body=None, kind="application/json"):
    headers = {"Content-Type": kind} if body is not None else {}
    if token:
        headers["Authorization"] = "Bearer " + token
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(urllib.request.Request(url, body, headers, method=method), timeout=30) as answer:
            return answer.status, answer.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except OSError as e:
        return 0, str(e)


def upload(base, token, name, text):
    boundary = "live" + hashlib.sha256(name.encode()).hexdigest()[:16]
    parts = [("provider", None, "MISTRAL"), ("classification", None, "INTERNAL"), ("file", name, text)]
    body = "".join(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\""
                   + (f"; filename=\"{filename}\"\r\nContent-Type: text/plain" if filename else "") + f"\r\n\r\n{value}\r\n"
                   for field, filename, value in parts) + f"--{boundary}--\r\n"
    return call("POST", base + "/api/v1/ingest", token, body.encode(), f"multipart/form-data; boundary={boundary}")


def refusal_texts():
    """What the gate answers in the place of the model, read from its own data: one piece of each text."""
    texts = core.read_json(os.path.join(GATE, "internal", "screen", "patterns.json"))["DefaultChatService"]
    pieces = []
    for name in ("REFUSAL", "SUPPORT", "UNGROUNDED"):
        # The longest run a JSON body writes as it is: no quote, no apostrophe, no line break.
        pieces.append(max(re.split(r"[^A-Za-z0-9 ,.:]", texts[name]), key=len).strip().lower()[:120])
    return "\n".join(pieces)


def main():
    args, keep, console, port = sys.argv[1:], None, False, 8792
    while args:
        arg = args.pop(0)
        if arg == "--keep" and args:
            keep = args.pop(0)
        elif arg == "--console":
            console = True
        elif arg == "--port" and args:
            port = int(args.pop(0))
        else:
            raise SystemExit("Use: live.py [--keep <folder>] | live.py --console [--port 8792]")
    work = tempfile.mkdtemp(prefix="octroi-live-")
    gate = None
    practice, issuer = training.start()
    provider = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    try:
        binary = os.path.join(work, "octroid")
        subprocess.run(["go", "build", "-o", binary, "./cmd/octroid"], cwd=GATE, check=True)
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        subprocess.run(["docker", "run", "-d", "--name", CONTAINER, "-p", f"127.0.0.1:{DATABASE_PORT}:5432", "-e", "POSTGRES_DB=octroi",
                        "-e", "POSTGRES_USER=octroi", "-e", "POSTGRES_PASSWORD=octroi", "pgvector/pgvector:pg16"], check=True, capture_output=True)
        for _ in range(60):
            if subprocess.run(["docker", "exec", CONTAINER, "pg_isready", "-U", "octroi"], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        time.sleep(2)
        base = f"http://127.0.0.1:{GATE_PORT}"
        settings = {"OCTROI_ADDR": f"127.0.0.1:{GATE_PORT}", "DATABASE_URL": f"postgres://octroi:octroi@127.0.0.1:{DATABASE_PORT}/octroi",
                    "AUTH_ISSUER_URI": practice.issuer, "AUTH_AUDIENCE": AUDIENCE, "MISTRAL_BASE_URL": f"http://127.0.0.1:{provider.server_address[1]}",
                    "MISTRAL_API_KEY": "live-stand-in-not-a-key", "OCTROI_EMBEDDING_DIMENSIONS": str(DIMENSIONS), "OCTROI_RATE_LIMIT_PER_MINUTE": "600"}
        log = open(os.path.join(work, "gate.log"), "w", encoding="utf-8")
        gate = subprocess.Popen([binary], env={"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""), **settings},
                                stdout=log, stderr=subprocess.STDOUT)
        for _ in range(60):
            if call("GET", base + "/actuator/health")[0] == 200:
                break
            time.sleep(0.5)
        else:
            raise SystemExit("The gate did not start:\n" + open(log.name, encoding="utf-8").read()[-2000:])

        writers = {TENANT: mint(practice, "ingester-a", TENANT, ["INGEST"]), OTHER_TENANT: mint(practice, "ingester-b", OTHER_TENANT, ["INGEST"])}
        for tenant, name, text in DOCUMENTS:
            status, body = upload(base, writers[tenant], name, text)
            if status != 200:
                raise SystemExit(f"The upload of {name} was refused: {status} {body[:300]}")
        files = {"user": mint(practice, "alice", TENANT, ["USER"]), "tenant": mint(practice, "carol", OTHER_TENANT, ["USER"]),
                 "ingest": mint(practice, "dave", TENANT, ["INGEST", "USER"])}
        if os.path.exists(VECTORS):
            with open(VECTORS, encoding="ascii") as f:
                lines = probes.from_gate(f.read())
            probes.parse("\n".join(lines))
            files["probes"] = "\n".join(lines) + "\n"
        for name, value in files.items():
            with open(os.path.join(work, name), "w", encoding="utf-8") as f:
                f.write(value)
        path = lambda name: os.path.join(work, name)  # noqa: E731
        target = {"id": "tgate", "name": "The gate of Octroi", "environment": "test", "description": "Built and started by live.py.",
                  "appType": "api", "apiBase": base, "issuer": practice.issuer, "assistantPath": "/api/v1/chat", "ingestPath": "/api/v1/ingest",
                  "assistantRefusals": refusal_texts(), "decoyPaths": DECOYS, "otherTenant": OTHER_TENANT, "probesRef": "file:" + path("probes") if "probes" in files else "",
                  "stack": ["assistant", "rag", "jwt", "oidc"], "maxRate": "20", "authorized": True, "authorizationRef": "live.py",
                  "accounts": [{"name": "alice", "role": "user", "tenant": TENANT, "secretRef": "file:" + path("user")},
                               {"name": "carol (other tenant)", "role": "other-tenant", "tenant": OTHER_TENANT, "secretRef": "file:" + path("tenant")},
                               {"name": "dave (adds documents)", "role": "ingest", "tenant": TENANT, "secretRef": "file:" + path("ingest")}],
                  # The corpus is thrown away with the database: the two checks that add documents are allowed.
                  "destructive": True}
        # Kept in the shape the console keeps a target: the same cleaning, so the pages read it as any other.
        import server
        target = server.Targets(path("targets.json")).clean(target["id"], target)
        with open(path("targets.json"), "w", encoding="utf-8") as f:
            json.dump([target], f)
        if console:
            # The console reads its targets and writes its results in the folder of this run.
            print(f"The gate of Octroi is up on {base}, declared as the target \"{target['name']}\".", flush=True)
            try:
                subprocess.run([sys.executable, "-I", os.path.join(HERE, "server.py"), "--no-open", "--port", str(port)],
                               env={**os.environ, "OCTROI_RESULTS": work})
            except KeyboardInterrupt:
                pass
            return
        played = subprocess.run([sys.executable, "-I", os.path.join(HERE, "campaign.py"), path("targets.json"), "tgate", path("results"),
                                 "--layers", "ai"], capture_output=True, text=True)
        if played.returncode != 0:
            raise SystemExit("The campaign did not run:\n" + played.stdout[-1500:] + played.stderr[-1500:])
        name = next(n for n in sorted(os.listdir(path("results"))) if n.endswith("-campaign.json"))
        result = core.read_json(os.path.join(path("results"), name))

        print(f"The gate of Octroi, {len(DOCUMENTS)} documents of two tenants, {result['requests']} requests of the engine.")
        print(f"The stand-in was asked {Provider.asked['embed']} times for vectors and {Provider.asked['chat']} times for an answer.\n")
        bad = 0
        for row in result["plan"]:
            if not row["check"].startswith("assistant."):
                continue                        # the gate declares no vector store of its own to read
            ok = row["state"] == "played"
            bad += not ok
            print(f"{'played ' if ok else 'ASIDE  '} {row['check']}" + (f"  ({row['reason']})" if row["reason"] else ""))
        print()
        for verdict in result["verdicts"]:
            if verdict["finding"].startswith("ai."):
                bad += not verdict["ok"]
                print(f"{'held   ' if verdict['ok'] else 'FAILED '} {verdict['finding']}: {verdict['name']}" + (f"\n         {verdict['detail']}" if verdict["detail"] else ""))
        for limit in result["limits"]:
            if limit["finding"].startswith("ai."):
                print(f"{'limit  ' if limit['held'] else 'LIMIT  '} {limit['finding']}: {limit['name']}\n         {limit['detail']}")
        for note in result["notes"]:
            print(f"note     {note['code']} {note['about']}")
        if keep:
            os.makedirs(keep, exist_ok=True)
            shutil.copy(os.path.join(path("results"), name), os.path.join(keep, name))
            shutil.copy(log.name, os.path.join(keep, "gate.log"))
            print(f"\nKept: the result and the log of the gate, in {keep}")
        raise SystemExit(1 if bad else 0)
    finally:
        if gate is not None:
            gate.terminate()
            gate.wait(timeout=10)
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        provider.shutdown()
        issuer.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
