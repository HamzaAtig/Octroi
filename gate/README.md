# The gate

The part of Octroi that stands in front of the application. One Go binary, `octroid`, on Postgres and
an OpenID Connect issuer. No model is called by what is written so far: every answer is
deterministic.

## What it does today

| Part | Package | Proof |
|---|---|---|
| Who the caller is: token, issuer, audience, tenant, roles | `internal/auth` | unit tests on a throwaway issuer |
| The request filter: scoring, decoys, fake keys, quarantine | `internal/sentinel` | vectors computed outside this code, scenarios |
| The detection rules: weights, decay, quarantine | `internal/threat` | test vectors |
| The audit trail, as a structured log and in the database | `internal/audit`, `internal/store` | Postgres integration tests |
| Tenant policy, tenant quota and scores, stored | `internal/store` | Postgres integration tests |
| The limits on the API: rate by address, rate by account, tenant quota | `internal/limit`, `internal/store` | unit tests, scenarios, Postgres integration test |
| The management endpoints: audit, policy, quota, sentinel | `internal/httpapi` | handler tests, reads and writes |
| The metrics, in the Prometheus text format | `internal/metrics`, `internal/server` | unit tests, scenarios |
| Decoy documents: the registry, the marker check, the rule that sets the alarm off, the document written into the corpus at start | `internal/canary`, `internal/store` | unit tests, Postgres integration test |
| Ingestion: the checks on an upload, in a fixed order, then chunks | `internal/ingest`, `internal/httpapi` | unit tests, scenarios, comparison with the first version |
| Masking of personal data and secrets, and the level read from the content | `internal/privacy`, `internal/textnorm` | 383 vectors computed by the first version |
| Screening of a document: instructions for the model, persona overrides, encoded instructions, links built to carry data out, invisible characters | `internal/screen` | 2568 vectors computed by the first version, comparison with the first version |
| Antivirus scan of an upload (clamd) | `internal/antivirus` | tests on a fake daemon |
| Vectors asked from a provider (Mistral, Ollama) | `internal/embed` | tests on a fake provider |
| The corpus: chunks and vectors in Postgres, the tenant boundary held by the database too | `internal/store` | Postgres integration test, run as an ordinary role |
| Vector search: the chunks a caller may read, by tenant, level and audience, checked again on each row | `internal/chat`, `internal/store` | unit tests, Postgres integration test, comparison with the first version |
| The rules on a question and on the chunks found for it: oversize and flooding, requests for the system prompt or for secrets, persona overrides, data sent to an address, encoded instructions, moderation, self-harm | `internal/screen` | 2598 vectors computed by the first version (kept out of the repository), unit tests |
| Chat: masking of the question, the prompt with untrusted context between markers drawn for the request, the model, then the checks on the answer (system prompt disclosed, links and images, personal data, a decoy quoted, grounding) | `internal/chat`, `internal/httpapi` | unit tests, handler tests, 77 scenarios compared with the first version |
| The models asked for an answer (Mistral, Ollama) | `internal/generate` | tests on a fake provider |
| Errors, request id, response headers | `internal/httpapi`, `internal/correlation`, `internal/server` | scenarios |
| Settings and the deployment guard | `internal/config` | unit tests |

## What is next

The path of a call to the model is written end to end: ingestion, search, the rules on a
question, the model, the checks on its answer. What is left is listed under *Known limits*: an
answer sent piece by piece as the model writes it, the JSON listing of the metrics, the rename of
the management prefix.

## Layout

```
cmd/octroid          the binary: reads the settings, wires the parts, serves
internal/config      settings from the environment, strict, and the deployment guard
internal/server      the request chain and the routes
internal/auth        who the caller is, from the Bearer token and nothing else
internal/sentinel    the request filter: scoring, decoys, fake keys, quarantine
internal/threat      the detection domain: weights, decay, quarantine, monitor, store port
internal/limit       the limits on the API: rate by key, tenant quota, counters, fallback
internal/canary      decoy documents: registry, marker check, screening of a search result, seeding
internal/ingest      what happens to an upload: checks, masking, level, chunks
internal/privacy     masking of personal data and secrets, level of a document
internal/textnorm    invisible characters
internal/screen      what a document, a question or an answer must not carry: patterns as data,
                     the normal form of a text, the decoding of encoded runs, the rules on a
                     question, the checks on an answer
internal/antivirus   the scan of an upload, through clamd
internal/embed       the providers of vectors: Mistral, Ollama, and which one is used
internal/chat        a question answered from the documents of a tenant: search, rules, prompt,
                     model, checks on the answer
internal/generate    the models asked for an answer: Mistral, Ollama
internal/metrics     counters and gauges, written in the Prometheus text format
internal/snapshot    a value read from the database and reused for a short time
internal/audit       the audit recorder: structured log and database
internal/httpapi     the endpoint handlers and the JSON answers
internal/store       Postgres: audit events, tenant overrides, threat scores, quota counters, chunks
                     and vectors, schema
internal/correlation the request id
internal/ident       the allow-list an identifier must match
internal/testissuer  a throwaway token issuer for tests
```

`threat`, `ident`, `metrics`, `snapshot`, `textnorm` and `privacy` depend on nothing. `screen`
depends on `textnorm` only. `store`
implements the ports `threat`, `limit`, `canary` and `ingest` define. `ingest` knows no provider,
no database and no HTTP: it is given an embedder, a store and a scanner. `chat` is built the
same way: it is given an embedder, a corpus and a generator. The handlers
still use the `store` types for tenant policy and quota: that moves to a domain package with the
data plane, when the same rules are needed by the chat and ingest paths.

## Request chain

![The request chain of the gate, step by step, with the refusal of each step](../docs/img/request-chain.svg)

Every request goes through, in this order:

1. correlation id (`X-Correlation-Id`, kept or generated)
2. response headers (never cached, never framed, type never guessed, no referrer, no feature of the device)
3. sentinel: quarantine check, header inspection, decoys, scoring when the request is over
4. rate by address, on `/api/v1/` only: counted before the token is read
5. token: a token that fails is refused here with 401
6. account gate: a quarantined account is refused wherever it connects from
7. rate by account, on `/api/v1/` only
8. tenant quota, on `/api/v1/` only: requests and estimated tokens of the minute
9. authorization on the path: health is open, `/actuator/**` needs `OPS`, `POST /api/v1/ingest`
   needs `INGEST`, the rest needs a valid token
10. route, with JSON answers for an unknown path or method

A caller over a limit gets 429 and a short body: `rate_limit_exceeded`, `tenant_rate_limit_exceeded`
or `tenant_token_budget_exceeded`. Health and the management endpoints are not limited, so an
operator can still read and change a quota while its tenant is over it.

- A rate gives a key its whole allowance at once, one minute after its first call, then every
  minute. It is counted by each instance: with three instances an account gets three allowances.
- The tenant quota is counted in the database, in one statement, so it is one budget for the
  whole deployment. When the database does not answer, each instance counts alone: the quota
  stays in force, per instance.
- The tokens of a request are estimated from its declared size, four bytes for a token, without
  reading the body. It is a cost guard, not a meter.
- A quota changed through the endpoint applies here at the next request, and on the other
  instances after `OCTROI_STATE_CACHE_SECONDS` at most.

Authorization comes before the route lookup. Without a token every path answers the same 401,
known or not, so the answers do not map what exists.

## Endpoints

All but health need a Bearer JWT signed by the issuer (RS256), with one of the expected audiences,
a subject, an expiry, and a `tenant_id` of a safe form. Sixty seconds of clock difference are
tolerated. Audit, policy and quota are scoped to the caller's own tenant. Sentinel is global.

- `GET /actuator/health`: `{"status":"UP"}`, or 503 `{"status":"DOWN"}` when the database does
  not answer.
- `GET /actuator/audit?eventType=&limit=`: the caller tenant's events, newest first. Limit default
  100, cap 1000, a value that is not a 32-bit integer is a 400. Timestamps are UTC, ISO 8601, with
  the shortest fraction that says the value.
- `GET /actuator/tenantpolicy`, `GET /actuator/tenantquota`: the defaults, and the caller tenant's
  override.
- `POST /actuator/tenantpolicy/{tenant}`, `POST /actuator/tenantquota/{tenant}`: a partial update,
  bounded to the caller's own tenant (403 otherwise). A refused value is a 400 with its reason.
  Arguments are read from the body, then from the query, which wins. A number or a boolean may
  come as a string. A `tenantId` argument replaces the one of the path, and the tenant check is
  made on the value that is used.
- `GET /actuator/sentinel`: the suspects, highest score first.
- `POST /actuator/sentinel/{caller}`: clears a caller's score and quarantine.
- `POST /api/v1/ingest`: one document, as a multipart form. Needs the `INGEST` role. Fields:
  `file` (required), `provider` (`MISTRAL` or `OLLAMA`), `classification` (`PUBLIC`, `INTERNAL`,
  `CONFIDENTIAL`, `RESTRICTED`; default `INTERNAL`), `allowedRoles` (comma-separated),
  `attributes` (a JSON object of texts). A field may come in the query. A field given twice is
  never a silent choice: the readers add up, two levels or two providers are refused. Answers
  `{"documentId": "..."}`. Not served when no provider of vectors is set up. See *Ingestion*.
- `POST /api/v1/chat`: one question, as JSON. Fields: `question` (required), `sessionId`
  (default `default`), `provider` (`MISTRAL` or `OLLAMA`, default `MISTRAL`), `documentId` (to
  search one document only). A number or a boolean is read as the text that writes it. Answers
  `{"answer": "...", "citations": [{"documentId", "chunkId", "score"}]}`. A question the rules
  refuse gets a 200 with a fixed refusal text and no citation: the model is not called. Not
  JSON is a 415, more than 1 MiB a 413. Not served when no provider of vectors is set up. See
  *Chat*.
- `POST /api/v1/chat/stream`: the same, answered as server-sent events: `delta` (text), then
  `done` (the citations), or `refusal` alone.
- `GET /actuator/prometheus`: the metrics, as text (`text/plain; version=0.0.4`). Like every
  management endpoint it needs the `OPS` role: give the scraper a token of its own.

## Metrics

| Name | Kind | What it says |
|---|---|---|
| `octroi_sentinel_signals_total{signal}` | counter | signals this instance scored, by signal |
| `octroi_sentinel_suspects` | gauge | callers with a remaining score or a quarantine |
| `octroi_sentinel_quarantined` | gauge | callers quarantined now. A jump is worth a page |
| `octroi_limit_refusals_total{limit}` | counter | calls refused with 429: `address`, `account`, `tenant_requests`, `tenant_tokens` |
| `octroi_http_responses_total{status}` | counter | answers sent, by status |
| `octroi_canaries` | gauge | decoy documents registered, across tenants |
| `octroi_state_outages_total{part}` | counter | calls the database refused while the service went on: `scores`, `usage`, `quota`, `canaries`. Zero in normal operation |
| `octroi_database_connections_in_use`, `octroi_database_connections_max` | gauge | the connection pool |
| `octroi_goroutines`, `octroi_memory_heap_bytes` | gauge | the process |
| `octroi_metrics_unread_total{metric}` | counter | times a metric could not be read and was left out |

- No label carries what a caller sends: no address, no account, no tenant, no path. The values of
  a label are closed lists, and a counter holds a hundred of them at most.
- A counter is kept by each instance. The two sentinel gauges are read from the database, so every
  instance gives the same value.
- A metric that cannot be read (the database is down) is left out of the answer and counted. The
  rest is still served.
- The registry is written for this service, under 200 lines, with no dependency. It has no
  histogram: no duration is measured yet.

## Ingestion

Writing to the corpus is a privileged act: what is stored there is later read to the model as
context. An upload goes through these steps, in this order, and the first refusal ends it.

1. The attributes of the caller cannot use a name the server keeps (`tenantId`, `documentId`,
   `chunkId`, `allowedRoles`, `classification`, `score`, `distance`), in any case or padding.
2. The readers named in `allowedRoles` are safe names, and roles the caller holds: nobody writes a
   document for readers they are not.
3. A `CONFIDENTIAL` or `RESTRICTED` document names its readers.
4. The content type is `text/plain`, `text/markdown` or `application/json`.
5. The size is under the limit, checked on what is read and not on what is announced.
6. The antivirus lets it through. A scanner that cannot be reached is a refusal.
7. The text is not empty.
8. The screening finds nothing in the raw text: no instruction for the model, no persona
   override, no instruction hidden by an encoding, no link built to carry data out, no invisible
   character. A tenant may keep a flagged document instead of refusing it (`rejectPoisoned` in
   its policy): it is then stored without its invisible characters, and scored the same.
9. The level is read from the content and raises the declared one, never lowers it: a secret
   makes it `RESTRICTED`, a bank or card number `CONFIDENTIAL`. A document raised to a level that
   needs readers, with none named, is given to `OPS` alone.
10. Personal data and secrets are masked, in the text, the file name and the attributes. Only
    the masked text goes to the provider of vectors and to the database.
11. The text is cut in chunks of 800 characters that overlap by 100, each gets its vector, and
    all the chunks are stored or none.

The tenant is the one of the token. No field of the form can name another.

A refusal is a 400 with its reason. Steps 1 and 2 are attempts to forge, step 8 is a planted
document: they are reported to the sentinel and scored against the caller. The audit trail gets
every refusal by the antivirus or by step 8, the level read from each document next to the one
declared, and every document stored.

In the database the tenant boundary is held twice. Each statement names its tenant, and a
row-level security policy on the vector table lets a transaction see or write only the rows of
the tenant it declared. A statement that forgets its tenant sees nothing. Postgres applies no
policy to a superuser or to a role with `BYPASSRLS`: connect the service with an ordinary role,
and set `OCTROI_REQUIRE_RLS=true` to refuse to start otherwise.

### Screening

`internal/screen` names what a document carries, in this order: `injection`, `jailbreak`,
`encoded-instruction`, `exfiltration`, `hidden-characters`. The refusal and the audit event give
the names found.

- The patterns are data: `internal/screen/patterns.json`. They are matched on a normal form of
  the text: no invisible character, no accent, lower case, look-alike letters of other alphabets
  read as Latin ones, single spaces.
- An encoded run is decoded and screened again: base64 and its URL form, with or without padding,
  wrapped over lines or cut into quoted pieces, hexadecimal, percent escapes, ROT13, and one more
  layer inside. It counts only when the decoded text is itself flagged: a pasted token or an
  image is left alone.
- A plain link is not flagged. An image a page would fetch by itself, a link whose query is made
  to receive data, and a link with a place left to fill are.

Nobody edits the patterns by hand, and none was written for this port. A script reads them from
the rules of the first version as they were compiled, and computes with those rules what each
detector answers on the texts of their own tests, each also encoded the ways the rules decode.
The gate must give the same answer on every one of the 2568 lines of
`internal/screen/testdata/reference.tsv`: a line holds a text, its normal form and the answers.

That file is not in this repository. It holds texts written to get past a screening, and the
repository is public. Its SHA-256 is here, in `reference.sha256`. Whoever has the first version
produces the file with the script below and puts it at that path: the tests then check it is
the expected one and play it. Without it, the tests that need it are skipped and say so; the
tests of the translation, of the normal form and of the decoding still run. Set
`OCTROI_REQUIRE_VECTORS=1` to make a missing file a failure.
A pattern the gate cannot play as written stops the start, and names the construct. One pattern looks behind and ahead, which Go does not do: it is played by code, and a
change of it in the first version stops the load. The script is `scripts/ScreeningDump.java` in
the repository of the first version; its header gives the command.

## Chat

A question goes through these steps, in this order. Nothing of the model reaches the caller
before the last one.

1. Personal data and secrets of the question are replaced by tokens drawn for the request. The
   model never sees them. They are put back in the answer.
2. The question is turned into a vector by the provider of vectors, and the six nearest chunks
   are searched. The search is bound to the tenant of the token, to the levels the roles of the
   caller are cleared for (`OPS` up to `RESTRICTED`, `HR` up to `CONFIDENTIAL`, everyone else up
   to `INTERNAL`) and to the audience of each document. Each row that comes back is checked
   again: one that the caller may not read is dropped and scored as `ISOLATION_MISMATCH`.
3. A decoy document among the results scores `HONEYTOKEN_USED` and never reaches the model.
4. The rules of `internal/screen` read the question and the chunks, in a fixed order. The first
   rule that blocks ends it: the caller gets the refusal text, the event `chat.policy` holds the
   reasons, and the signal `BLOCKED_PROMPT` is scored. A question that expresses an intent of
   its author to harm themself gets a text of support, not a refusal. A rule that finds
   something in a chunk does not block: the chunk is cleaned. The question is judged twice, with
   its personal data replaced by tokens and as it was written, and the stricter verdict is kept:
   a token put in the place of a secret does not take a question out of the reach of a rule.
5. The prompt is built. The chunks sit between two markers that hold a value drawn for the
   request, and the rules given to the model say that what is between them is data.
6. The model answers. An answer that repeats that value or a line of its rules is withheld
   (`PROMPT_LEAK`). In any other answer, what would make a page fetch something is defused,
   links lose the queries that carry data, personal data and secrets are masked.
7. A marker of a decoy in the answer withholds it. Then the answer is compared with the chunks,
   by a count of words: `OCTROI_GROUNDING_MODE` says whether a low coverage is only recorded
   (`FLAG`), refuses the answer (`ENFORCE`), or is not computed (`OFF`). It catches an answer
   that owes nothing to the documents, not a wrong one.

Events written: `chat.policy`, `chat.output_guard`, `chat.grounding`, `chat.response`. None
holds the question or the answer.

The rules on a question are proven like the screening of documents: `testdata/chat.tsv` holds
2598 lines computed by the first version, the gate must agree on each, the file stays out of the
repository and its SHA-256 is in `chat.sha256`.

## Decoy documents

A decoy is a document no honest question needs. It carries a unique marker and reads like a note
worth stealing. One by tenant, kept in the database so that the marker outlives a restart.

- The alarm goes off when the decoy is the best match of a search and the match is close. A
  search returns the nearest chunks however far they are: in a small corpus the decoy comes back
  for any question, and that is not an alarm.
- A decoy never goes to the model, alarm or not.
- A marker found in an answer about to be returned is an alarm in every case.
- Nothing in the marker, the document id or the stored row says what it is.
- At start, each tenant of `OCTROI_CANARY_TENANTS` that has no decoy gets one, written into its
  corpus and open to the role `USER`. A decoy whose document could not be written is forgotten,
  and the next start tries again.

## Settings

Read from the environment. A value that cannot be read stops the start.

| Variable | Default | Meaning |
|---|---|---|
| `OCTROI_ADDR` | `127.0.0.1:8090` | listen address, loopback by default |
| `DATABASE_URL` | local development database | Postgres |
| `AUTH_ISSUER_URI` | local development issuer | token issuer |
| `AUTH_AUDIENCE` | `octroi-api` | accepted audiences, comma-separated |
| `OCTROI_ALLOWED_TENANTS` | empty | tenants served; empty accepts all the issuer signs |
| `OCTROI_ALLOW_INSECURE_ISSUER` | `false` | accept an http issuer off loopback (isolated lab) |
| `SENTINEL_MODE` | `observe` | `off`, `observe` or `enforce` |
| `SENTINEL_SECRET` | random | signs the decoy keys; set the same value on every instance |
| `OCTROI_TRUSTED_PROXIES` | empty | proxies whose `X-Forwarded-For` is believed |
| `OCTROI_STATE_CACHE_SECONDS` | `5` | how long a score read for a request is reused |
| `OCTROI_AUDIT_RETENTION_DAYS` | `90` | audit events kept in the database, 0 keeps all |
| `OCTROI_POLICY_MODERATION_WARN` | `2.0` | default warning threshold of a tenant |
| `OCTROI_POLICY_MODERATION_BLOCK` | `4.0` | default blocking threshold of a tenant |
| `OCTROI_INGEST_REJECT_POISONED` | `true` | default: refuse a document that hides characters, instead of storing it without them |
| `OCTROI_INGEST_MAX_BYTES` | `10485760` | largest document accepted |
| `OCTROI_INGEST_AUTO_CLASSIFY` | `true` | read the level of a document from its content |
| `OCTROI_ANTIVIRUS` | `noop` | `noop` (no scan) or `clamav` |
| `OCTROI_ANTIVIRUS_ADDRESS` | `127.0.0.1:3310` | address of clamd |
| `OCTROI_ANTIVIRUS_TIMEOUT_MS` | `5000` | time given to a scan |
| `MISTRAL_API_KEY` | empty | key of the Mistral API; empty turns this provider off |
| `MISTRAL_BASE_URL` | `https://api.mistral.ai` | https, or an address on this machine |
| `MISTRAL_EMBED_MODEL` | `mistral-embed` | model that computes the vectors |
| `OLLAMA_BASE_URL` | empty | address of an Ollama server; empty turns this provider off |
| `OLLAMA_EMBED_MODEL` | `nomic-embed-text:latest` | model that computes the vectors |
| `OCTROI_EMBEDDING_PRIMARY` | `MISTRAL` | provider used when the one asked for is not set up |
| `OCTROI_EMBEDDING_TIMEOUT_SECONDS` | `30` | time given to a request to a provider |
| `MISTRAL_CHAT_MODEL` | `mistral-large-latest` | model that writes the answers |
| `OLLAMA_CHAT_MODEL` | `llama3.1:8b` | model that writes the answers |
| `OCTROI_GENERATION_TIMEOUT_SECONDS` | `60` | time given to a model for one answer |
| `OCTROI_GROUNDING_MODE` | `FLAG` | `OFF`, `FLAG` (record a low coverage) or `ENFORCE` (refuse the answer) |
| `OCTROI_GROUNDING_MIN_COVERAGE` | `0.3` | share of an answer the chunks must support |
| `OCTROI_CANARY_MIN_SCORE` | `0.5` | how near a decoy must be to a question to count as used |
| `OCTROI_EMBEDDING_DIMENSIONS` | read from the table | size of the vectors; needed once, to create the vector table |
| `OCTROI_REQUIRE_RLS` | `false` | refuse to start when the database does not hold the tenant boundary |
| `OCTROI_CANARY_TENANTS` | empty | tenants that get a decoy document |
| `OCTROI_QUOTA_REQUESTS_PER_MINUTE` | `120` | default quota of a tenant, in requests |
| `OCTROI_QUOTA_TOKENS_PER_MINUTE` | `100000` | default quota of a tenant, in tokens |
| `OCTROI_RATE_LIMIT_PER_MINUTE` | `60` | calls to the API one account may make in a minute |
| `OCTROI_RATE_LIMIT_ADDRESS_PER_MINUTE` | `600` | the same for one network address, counted before the token is read |

Off a loopback address the service refuses to start with an http issuer or the development
database password.

With no provider of vectors (`MISTRAL_API_KEY` and `OLLAMA_BASE_URL` both empty) the service runs
without a corpus: ingestion and chat are not served and no decoy is written. One corpus has one size of
vector: a vector of another size is refused at the first upload. Two models that give vectors
of the same size are not told apart, and their vectors cannot be compared: keep one model for the
life of a corpus.

Behind a proxy, set `OCTROI_TRUSTED_PROXIES` to the proxy address. Without it every caller is
scored under the proxy address, and in `enforce` mode one scanner would quarantine everyone.

## Run

Needs a Postgres and an OpenID Connect issuer.

```bash
go run ./cmd/octroid
```

The tables are created at start, under a lock, so several instances may start at once. The issuer
is read on the first request, so the service may start before it.

## Test

```bash
go test -race ./...
```

Unit tests and scenarios run offline. The scenarios (`internal/server/scenario_test.go`) run the
whole chain against a throwaway token issuer: a token forger, a decoy thief, a taken-over account,
a path sweep, an operator crossing tenants, a caller behind the proxy, a busy account, an address
that sends bad tokens, a tenant over its quota, an operator who reads on the metrics what happened,
an ingester whose document is stored masked under her tenant, a holder of the ingestion role who
tries to plant documents. The chat has its own bench in `internal/chat`: who may read what, a
refused question that never reaches the model, decoys, each check on an answer.

The gate was compared with the service it was ported from, request by request. What was compared,
what it needs and the last result are in [docs/parity.md](docs/parity.md).

The campaign engine plays its checks on the running gate: `python3 -I ../engine/live.py`, see the
README of the engine.

The database tests need a throwaway Postgres with the pgvector extension
(`pgvector/pgvector:pg16`), reached as a superuser: the vector test creates an ordinary role and
checks the tenant boundary as that role. They empty tables, so they ask for a confirmation:

```bash
TEST_DATABASE_DISPOSABLE=yes \
TEST_DATABASE_URL=postgres://octroi:octroi@localhost:5433/octroi \
  go test ./internal/store -run Postgres
```

## Known limits

- The audit log line goes to the standard output. Sending it to a file or a collector is left to
  the platform.
- The stream route asks the model for its whole answer, checks it, then sends it. The first
  version did the same. Sending the answer as the model writes it needs the check of
  `StreamGuard`, which is written, and a streaming client of each provider, which is not.
- The grounding counts words. An answer that uses the words of the documents to say something
  false passes it.
- The score of a chunk in a prompt is written with four decimals, rounded to the nearest even
  digit on the exact value. The first version rounds the decimal writing of the number, and
  writes the decimal sign of the machine it runs on. A tie between the two is possible on the
  last digit.
- The first line of the rules given to the model names this product, not the first version.
- The screening looks for known wordings, in English and French. A wording it does not know is
  not seen. It is one layer: the level, the readers and the tenant boundary do not depend on it.
- A pattern that ignores case does so for every alphabet in the gate, for the Latin letters only
  in the first version. No vector shows a difference.
- The screening costs processor time in proportion to the document: measured on one dev machine,
  0.75 s for 1 MiB of plain text, 7 s for 10 MiB, and up to 19 s for 10 MiB made of one wrapped
  encoded run. It is linear, never worse, and bounded by `OCTROI_INGEST_MAX_BYTES`. Lower that
  limit if uploads are small, since one account may send 60 a minute.
- A document is plain text, markdown or JSON. No PDF, no office format.
- The level and the masking recognise formats (addresses, phone numbers, bank and card numbers,
  national numbers, keys). They do not understand a text: a secret written in words is not seen.
- A marker written by the first version starts with its product name. It is still recognised. A
  new one starts with `ref-`.
- The first version also listed its metrics as JSON, under `/actuator/metrics`. That is not
  written: the text format is the one scrapers read.
- The rates by address and by account are counted by each instance, in memory.
- The management endpoints sit under `/actuator/`, the prefix of the first version. A rename is
  planned with the public API.

## Measured footprint (one dev machine)

| Metric | Value |
|---|---|
| Startup | under 30 ms |
| Resident memory | 12 MB |
| Artifact | 15 MB static binary |

Taken before the request filter was added.
