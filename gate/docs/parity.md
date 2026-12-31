# The gate, compared with the service it was ported from

The gate was written from a Java service, endpoint by endpoint. Each endpoint was kept only once
both services gave the same answers to the same requests. This page says what was compared, what
the comparison needs, and what the last run gave.

## What is compared

One script starts the two services on the same Postgres and the same token issuer, seeds the same
data, and sends each request to both. For each pair it compares what a client can see:

- the status;
- the headers a client or a scanner reads: content type, `WWW-Authenticate`, `Allow`,
  `X-Content-Type-Options`, `X-XSS-Protection`, `Cache-Control`, `Pragma`, `Expires`,
  `X-Frame-Options`, and whether a correlation id is given;
- the body;
- for a request that writes: the rows stored and the events written to the audit trail.

The provider of vectors and the model are one stand-in on the same machine, for both services. No
text leaves the machine, and the script fails if the reference called a provider outside it.

## The last run

2026-12-31: **210 pairs the same, 0 different.** 77 of them are questions to the chat, as one
answer or as events. 20 of those are drawn from the screening vectors, one for each set of reasons.
Every line is in [parity-2026-12-31.txt](parity-2026-12-31.txt).

Two kinds of line are not an equality, and say so:

- 40 lines end with `content type: accepted difference`. On these refusals the two services give
  the same status and the same body, and name the type of the body in two ways.
- 1 line compares the largest upload: the reference stops at 1 MiB, the gate at its stated limit
  (`OCTROI_INGEST_MAX_BYTES`).

Three things of the gate are not in the reference, and the script does not look at them: a question
is judged as written as well as masked, and two headers are set on every answer (`Referrer-Policy`,
`Permissions-Policy`). The run above was played with them.

## Who can play it again

The script is not in this repository: it needs the reference, which is not published here.

| To play it again you need | Where it is |
|---|---|
| The script, `scripts/parity-octroi.sh` | the reference repository. SHA-256 of the version that gave the run above: `fce41ec18fee5349d9b4f1b0e4b8a163e23c8d77b1a51d15b6800d0f14522868` |
| The built reference (a JDK 21) and its local token issuer | the reference repository |
| The screening vectors, `internal/screen/testdata/*.tsv` | kept off this repository. Their SHA-256 are in `internal/screen/testdata/*.sha256` |
| docker (a throwaway Postgres on 5433) and Go | any machine |

Someone who has this repository only cannot replay the comparison. What they can replay:

- the tests of the gate (`go test -race ./...`), which hold the scenarios of the whole chain;
- the checks of the campaign engine on the running gate (`python3 -I ../engine/live.py`), which
  need neither the reference nor, but for one check, the vectors.

What the file of results proves is limited to this: on that day, on one machine, the two services
gave the same answers to these 210 requests.
