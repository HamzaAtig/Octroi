# ADR 0002: A verdict says how well it is proven, and the checks are measured

Status: Accepted
Date: 2027-01-01

## Context

A review of the engine on 2027-01-01 found that its verdicts were not equal. A failure read from a
status code, a failure read from a header and a failure shown by two answers that differ were counted
the same, and each could open an attack path. Facts of that day:

- A report said "n of m checks passed". Nothing told an attack that was demonstrated from a posture.
- A capability was granted by any failure, so an attack path could rest on a missing header.
- Some confirmations were made after the check, by another part of the engine.
- A failure named the ids of its exchanges. Nothing said which was the control and which the attack.
- Every check was proved on the practice target only. That target shares the assumptions of the
  engine: a refusal is a 401, an address that does not exist is a 404, the same request gets the
  same body.

The first measure behind five conditions of a real deployment counted 423 false positives and 30
false negatives on 324 campaigns.

## Decision

1. A failure carries a level of proof, written with its observation in `engine/observed.json`:
   `proven` (a differential against a control, or a body that was read), `signal` (a status or a
   single sign), `declared` (read from the target's own metadata or token), `present` (a header or
   a posture). A report opens with three numbers: attacks proven, signals to confirm, checks played
   of those that applied.

2. Only a failure that is `proven` or a `signal` grants a capability. A posture or a declared setting
   is counted and opens no attack path.

3. A confirmation is a differential, played in the check itself: a control, then the attack, and the
   two answers compared. A refusal by a front (403, 429) is not read as a defense that held.

4. A failure that is `proven` or a `signal` names what to play again, in its observed values and
   without a change of the result format: `control`, `attack` (id, status, size and digest of the
   body) and `variant` (a name of a closed list). A payload of the person who tests is named by its
   digest, never by its text.

5. The checks are measured. `measure.py` plays the hardened practice target and each weakness behind
   each condition, and counts every verdict against what was expected. Where the engine cannot
   judge, it says a limit with a code, and gives no verdict. The product signatures are played on
   real instances of the products, one container at a time.

6. The counts hold the level of proof. `engine/measured.json` keeps the counts, the two rates and
   the failure codes of each check. A code declared `proven` whose check failed once where nothing
   was open fails the tests: its level goes down to `signal`, or the check is corrected.

7. Both engines follow these rules. The Go engine is compared with the first one behind the
   conditions too.

## What is not decided here

- The measure is made on a target the engine was written against. A target written by someone else
  would say more. None is in the repository.
- Each product was played for one signature, in one or two settings. vLLM, llama.cpp and OpenSearch
  were not played. What Chroma and Ollama answer once a key is asked in front of them is not
  measured.
- The rate of a check is not shown on a verdict of a report. It is shown in the catalogue of the
  console, by group of checks.
- What a signed-in user can reach beyond the declared test accounts is not explored.
- Octroi has no signed release, no bill of materials and no scan of its own dependencies.

## Consequences

- A limit lowers coverage, not truth. Behind a front that stops the caller after 60 requests, 17 of
  61 weaknesses are found and the rest is said as not judged.
- A target that answers a refusal with status 200 must declare how it words that refusal
  (`assistantRefusals`). Without it the engine cannot tell a refusal from an answer, and says so.
- A new check comes with its expected failures on the practice target, or the measure does not
  count it.
- An auditor can send again the request of a failure that carries no secret, and compare the status,
  the size and the digest with the result.
