# ADR 0001: Octroi, one product on a catalogue of data

Status: Accepted
Date: 2026-12-31

## Context

The product is made of two things that started in an earlier project and grew apart from it:

- the gate: the service that stands in front of an AI application, checks every call, isolates
  tenants, traps and quarantines attackers, and keeps the audit trail (Go, `gate/`);
- the campaign engine: it tests a declared target, proves what holds and what does not, and says
  how to correct it (`engine/`).

The question was whether the target, an engine close to ARTEX in what it gives, holds as it stood.
Measured facts on 2026-12-31:

- ARTEX is about 788 000 lines of Go under AGPL-3.0. A model is its engine. On this machine a local
  model took 356 seconds a call and no request reached the target.
- Our engine had 20 checks on 3 of the 8 layers of its catalogue, 4 chains, 18 correction sheets.
  The check list, the chains and the texts were spread over code, a generated file and a JSON file.
- Nothing was remembered from one run to the next beyond a comparison with the run before.
- The model mode was named and not written.

## Decision

1. One product, named Octroi, with two parts. The gate defends. The engine audits and proves. Both
   live in one repository (`gate/` and `engine/`). The octroi was the post at a town gate where what
   came in was declared, checked and written in a register: the name covers both parts.

2. The target is not parity with ARTEX. ARTEX explores with a model and real tools. Octroi plays a
   closed catalogue: narrower, but the same run gives the same proof, and every failure comes with
   its cause and its correction. What we take from ARTEX is ideas (the retest loop, the trace of who
   decided, the budgets), never code: its licence (AGPL-3.0) does not allow it in a product under
   another licence.

3. The catalogue is data. A pack is one JSON file (`engine/engine/packs`). It holds a layer, its
   technologies, its sources, its groups of checks with their texts in two languages, its checks, its
   capabilities and its chains. The engine knows the shape of a pack and nothing of what it holds.
   A check is of kind `code` (a function carries its id) or of kind `http`: one read-only request and
   rules about the answer, with no code. A pack that breaks the shape stops the start and names the
   place of the fault. More packs can be added from other folders (`LAB_PACKS`).

4. The schema borrows its words from ISO/IEC 27005 and its references from named frameworks.
   A layer and its technologies are the supporting assets. The attack of a group is the threat, a
   failed check is a vulnerability, the control of a group is the control, its fix is the treatment,
   a capability is a consequence, a chain is a risk scenario. Each group names the entries it
   answers to in ISO/IEC 27002:2022, DORA, OWASP (Top 10:2025, API Security 2023, WSTG), MITRE
   ATT&CK and CWE. A group may cite only an entry of `engine/frameworks.json`, and an entry enters
   that file only after it was read on its source. The file says how each framework was read.

5. Three steerings on one base. The engine plays its own selection in the three modes. A person may
   narrow it or add to it. A model may add to it. Nobody adds a check the packs lack.
   The model is offered the optional checks and the checks no technology of the target calls for.
   It is told ids of the closed lists only: nothing the target said, no address, no answer. It
   answers check ids of the offer; anything else is dropped and counted. When it is not set, does
   not answer or answers something else, the campaign goes on as the engine alone plays it.
   So the model mode grows with the packs: a new optional check is a new thing a model may add.

6. Memory across runs. A campaign can play again what failed in an earlier one and says what was
   fixed, what is still open, what was not played. A ledger says, for each check that ever failed
   on a target, whether it is open or fixed, since which run, in how many runs it failed and how
   many times it came back.

7. One language for the product: Go. The gate is written in Go. The engine moves to Go after the
   catalogue is data. It is now: the packs carry over as they are, and only the engine and the
   functions of the `code` checks are rewritten.

## What is not decided here

- The layers `ai` and `model` have one check each: whether a vector store or a model server answers
  without a key. They are the promise of the product and hold little yet. Each check needs its
  sources read first, like the others.
- The assumption that a closed catalogue finds enough is not measured. The measure is one ARTEX run
  with a hosted model on the lab target, compared with the catalogue. It needs a key and a budget.
- A person does not yet confirm what the model added before it is played. The trace shows it after.
- The ISO/IEC 27002 attributes (control type, security properties) are not in the schema: they were
  not read on the standard.

## Consequences

- Adding a layer, a technology, a read-only check, a chain or a framework entry is a change of data,
  with the same tests as the rest: texts in two languages, sources, frameworks.
- A check that needs logic still needs a function. The pack says so (`kind: code`), and the start
  fails if the function is missing.
- The texts are edited in the packs, nowhere else.
- A report can be read against a framework: a failed check points to the ISO control, the DORA
  article and the OWASP category it answers to.
