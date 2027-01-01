# Octroi

A gate that defends an AI application, and an engine that audits it.

The octroi was the post at a town gate. What came in was declared, checked, and written in a
register. This project does the same for an application built on a language model: it checks every
call, it tests the application the way an attacker would, and it keeps the proof of both.

![Octroi: the gate in front of the application, the engine that tests it](docs/img/overview.svg)

## What it is for

Teams that put a language model in front of users or data have two questions. Does our defense hold?
And when it does not, what do we correct, and where? Octroi answers both with the same rules:

- **Deterministic.** The same test on the same target gives the same result. A model can help choose
  what to test. It never decides what was found.
- **Provable.** Every verdict keeps the request that was sent and the answer that came back, with
  the secrets removed. A failure says how well it is proven, and names the exchanges to play again.
- **Measured.** Each check is counted against what was expected, on a practice target and behind
  the conditions of a real deployment. What the engine cannot judge is said as a limit, not as a
  verdict.
- **Correction first.** A failure comes with its cause, the control that should have held, and the
  fix in the words of the product in use (Spring, Keycloak, Tomcat, an API gateway).
- **Readable against a framework.** Each group of checks points to the entries it answers to in
  ISO/IEC 27002:2022, DORA, the OWASP lists, MITRE ATT&CK and CWE.

## The two parts

### The gate (`gate/`, Go)

A service in front of the application. The target:

- checks the token of every call and binds the caller to one tenant;
- isolates tenants in the data, in the search index and in the answers of the model;
- limits calls and tokens by address, by account and by tenant;
- sets traps: decoy pages, fake keys that name the thief, decoy documents;
- scores what looks like an attack and quarantines the caller;
- screens what goes to the model and what comes back (injection, poisoned documents, leaks,
  answers with no source);
- writes an audit trail that can be read by tenant.

### The engine (`engine/`)

A campaign engine with a web console. The target:

- a person declares a target: its addresses, its test accounts, what it is made of, and the right
  to test it;
- the engine plays the checks the target calls for, layer by layer: hosting, servers, front,
  identity, application, database, AI stack, model;
- a failed check says its level of proof: `proven`, `signal`, `declared` or `present`. A report opens
  with three numbers: the attacks proven, the signals to confirm, the checks played of those that
  applied;
- a failure that is proven or a signal grants a capability, and capabilities compose attack paths:
  the report shows how far an attacker would get, and which defense stopped them;
- three ways to steer: the engine alone, a person who chooses, or a model that may add checks from
  the catalogue and nothing else;
- one report for three readers: the person who decides, the architect, the team that corrects;
- memory across runs: what was fixed, what is still open, what came back;
- one remediation ticket for each failed check, with its proof before and after: a run opens it, a
  run closes it, and it opens again by itself if the check comes back.

The catalogue is data. A layer, a technology, a read-only check, an attack path or a framework entry
is added in a JSON file, with its texts in English and French and its sources. The engine is not
changed.

## State today

This is the honest list. What is not in the first column is not done.

| | Done and tested | In progress | Planned |
|---|---|---|---|
| Gate | Token checks, tenant binding, the request chain, decoys and fake keys, scoring and quarantine, audit trail, tenant policy and quota settings, rate limits by address and by account, tenant quota applied to the calls, metrics, decoy documents written into the corpus and their alarm rule, ingestion (checks on an upload, masking of personal data and secrets, level read from the content, antivirus, vectors from Mistral or Ollama, tenant boundary held by the database), screening of documents (instructions for the model, persona overrides, encoded instructions, links built to carry data out, invisible characters), vector search bound to tenant, level and audience, rules on a question (oversize, flooding, requests for the system prompt, persona overrides, encoded instructions, moderation), chat with Mistral or Ollama, checks on an answer (system prompt disclosed, links, personal data, decoys, grounding), deployment guard | Nothing | An answer sent as the model writes it, the rename of the management prefix |
| Engine | Scope and rate rules, kept proof, 52 checks on the 9 layers of the catalogue (survey, hosting, servers, front, identity, application, databases, AI stack, model), a level of proof on each failure, the control and the attack of a failure named so that it can be played again, limits said in place of a verdict behind five conditions of a real deployment (a refusal answered 200, a server that answers any address, a body that changes, a front that stops the caller, expired test tokens), the checks counted on the practice target (366 campaigns, no false positive, no false negative), the product signatures played on real instances of Qdrant, Weaviate, Chroma, Ollama, Elasticsearch and CouchDB, attack paths, three steerings, retest, ledger across runs, remediation tickets closed by a retest only, tenant boundary and refusal by default played as reads, seven checks that speak to the assistant of a target (entry, ingestion, tenant boundary of the answers, bounds of a question, screening with the probes of the person who tests, and, only when the target allows tests that change data, readers and level of a document and a document with hidden characters), methods that write sent without a token under the same agreement, report by role, an account of each campaign in nine sections with how it ran, the time it took and its figures as charts, English and French. The checks on the assistant, played on the running gate (`engine/live.py`) | More checks as data on the layers hosting, front, application and databases, where the first ones only read what is left open. An assistant with another contract than `question` in, `answer` and `citations` out. The engine in Go: 32 of the 47 checks, the catalogue, the rules of a request, two of the three steerings, compared with the first engine on the practice target | The rest of the engine in Go: the checks of identity that forge a token or read the sign-in pages, the injection check, those of the assistant, the steering by a model, then the console server |
| Frameworks | ISO/IEC 27002:2022, DORA, OWASP Top 10:2025, OWASP API Security 2023, OWASP testing guide, MITRE ATT&CK, CWE, on the groups written. OWASP Top 10 for LLM applications 2025 and MITRE ATLAS on the AI stack, the model and the assistant | | The ISO/IEC 27002 attributes of each control |

Limits to know:

- Octroi plays a closed catalogue of known weaknesses. It does not explore, and it finds nothing the
  catalogue does not name. It is not a defense against an attacker who brings something new, and it
  replaces neither a red team nor detection in production.
- The engine tests what no account and the declared test accounts can reach. It does not walk an
  application after sign-in: no crawl, no business logic.
- The counts of the measure are those of the practice target, which the engine was written against.
  On real products, six were played, for one signature each.
- Octroi has no signed release, no bill of materials and no scan of its own dependencies yet.
- The gate carries the calls to the model, and was compared with the first version on a fake
  provider. It has not served a real deployment yet.
- The engine sends questions to an assistant only when the target names its route. The texts meant
  to get past a screening are never in this repository: the gate proves its rules on a file kept
  out of it, and the engine plays the file of the person who tests.
- The model steering is tested against a model written for the tests, not yet against a real one.

## Start

The gate:

```
cd gate
go test ./...
go build -o bin/octroid ./cmd/octroid
```

Its settings and what it needs to run are in `gate/README.md`.

The console of the engine, with invented data and a practice target that lives in the console:

```
engine/console.sh --demo
```

It needs Python 3 and, once, Node.js to build the pages. It listens on this machine only.

The tests of the engine:

```
python3 engine/test_engine.py
python3 engine/test_server.py
python3 engine/test_codes.py
python3 engine/test_contract.py
cd engine/web && npm test
cd engine && go test -race ./... && python3 -I parity.py
python3 -I engine/live.py
```

The last one plays the checks of the engine on the running gate, on this machine. It needs docker
and Go. The others, and the tests of the gate, run on every push (`.github/workflows/ci.yml`).

The measure of the checks, and the product signatures on real instances (needs docker):

```
python3 engine/measure.py
python3 engine/measure.py --real
```

## Layout

```
gate/      the gate, in Go: one binary, octroid
engine/    the campaign engine, its catalogue (engine/engine/packs) and its console (engine/web).
           It is being written again in Go (engine/cmd, engine/internal), beside the first one
docs/adr/  the decisions, in order
docs/img/  the diagrams, drawn by docs/img/draw.py
```

## Documentation

| Where | What |
|---|---|
| [gate/README.md](gate/README.md) | The gate: what it does, its request chain, its endpoints, its settings, its limits |
| [engine/README.md](engine/README.md) | The engine: the rules of a request, the catalogue, the levels of proof, the measure, the steerings, the tickets, the port to Go |
| [docs/README.md](docs/README.md) | The diagrams and the decisions |
| [docs/adr](docs/adr) | Why the product is built this way |

## Rules of use

The engine sends requests to the target it is given. Run it only against a system you have the
right to test. A campaign does not start unless the target carries that confirmation, names its
addresses, and is a test or pre-production environment.

## License

Octroi is not open source. Personal use is free. Any professional use needs a paid license, and in
a professional context the code may not be copied, forked or reused without a written agreement.
See `LICENSE`.
