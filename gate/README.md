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
| Errors, request id, response headers | `internal/httpapi`, `internal/correlation`, `internal/server` | scenarios |
| Settings and the deployment guard | `internal/config` | unit tests |

## What is next

In this order: decoy documents, the metrics endpoints. Then the path of the calls to the model:
ingestion, chat, embeddings, vector search, screening of prompts and answers, antivirus.

## Layout

```
cmd/octroid          the binary: reads the settings, wires the parts, serves
internal/config      settings from the environment, strict, and the deployment guard
internal/server      the request chain and the routes
internal/auth        who the caller is, from the Bearer token and nothing else
internal/sentinel    the request filter: scoring, decoys, fake keys, quarantine
internal/threat      the detection domain: weights, decay, quarantine, monitor, store port
internal/limit       the limits on the API: rate by key, tenant quota, counters, fallback
internal/audit       the audit recorder: structured log and database
internal/httpapi     the endpoint handlers and the JSON answers
internal/store       Postgres: audit events, tenant overrides, threat scores, quota counters, schema
internal/correlation the request id
internal/ident       the allow-list an identifier must match
internal/testissuer  a throwaway token issuer for tests
```

`threat`, `limit` and `ident` depend on nothing. `store` implements the ports `threat` and `limit`
define. The handlers
still use the `store` types for tenant policy and quota: that moves to a domain package with the
data plane, when the same rules are needed by the chat and ingest paths.

## Request chain

Every request goes through, in this order:

1. correlation id (`X-Correlation-Id`, kept or generated)
2. response headers (never cached, never framed, type never guessed)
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
| `OCTROI_INGEST_REJECT_POISONED` | `true` | default: refuse a document that carries instructions |
| `OCTROI_QUOTA_REQUESTS_PER_MINUTE` | `120` | default quota of a tenant, in requests |
| `OCTROI_QUOTA_TOKENS_PER_MINUTE` | `100000` | default quota of a tenant, in tokens |
| `OCTROI_RATE_LIMIT_PER_MINUTE` | `60` | calls to the API one account may make in a minute |
| `OCTROI_RATE_LIMIT_ADDRESS_PER_MINUTE` | `600` | the same for one network address, counted before the token is read |

Off a loopback address the service refuses to start with an http issuer or the development
database password.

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
that sends bad tokens, a tenant over its quota.

The database tests need a throwaway Postgres. They empty tables, so they ask for a confirmation:

```bash
TEST_DATABASE_DISPOSABLE=yes \
TEST_DATABASE_URL=postgres://octroi:octroi@localhost:5433/octroi \
  go test ./internal/store -run Postgres
```

## Known limits

- The audit log line goes to the standard output. Sending it to a file or a collector is left to
  the platform.
- The signal counter and the suspects gauges are not published yet: there is no metrics endpoint.
  The same holds for the count of database outages the limits and the scores went through.
- No route answers under `/api/v1/` yet. The limits apply there already: a call that passes them
  ends in 404 until ingestion and chat are written.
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
