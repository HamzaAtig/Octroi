# The engine

The part of Octroi that tests a declared target and says what to correct. Python, standard library
only. Its console is a web application served on this machine.

```
console.sh       builds the pages when needed and starts the console
server.py        the console: results, history, targets, start and follow-up of a run
campaign.py      plays one campaign on one target and writes its result
engine/          the rules every request goes through, and the catalogue
engine/packs/    the catalogue: one JSON pack a layer
training.py      a practice target with weaknesses that open one by one, behind conditions of a real deployment
measure.py       counts what each check got right and wrong on it, and on real instances of the products
real.py          starts those instances one at a time (lab/real.json), with Docker
third.py         plays a whole campaign on real weak products (lab/third.json), with Docker
battery/         the texts of an earlier fixed battery, kept so that its results stay readable
web/             the pages (React, TypeScript)
```

![How a campaign runs, from a declared target to remediation tickets](../docs/img/campaign.svg)

## Rules every request follows

- It goes only to an address the target declares, never further by a redirect.
- It waits its turn: the rate of the launch profile, or a rate the target overrides.
- It is recorded with its answer. A secret is written as a name, a value that looks like one is masked.
- It writes nothing, unless the person who describes the target allows tests that change data
  (one box of the Targets page). Then, and only then: POST, PUT, PATCH and DELETE are sent without
  a token and with an empty body to the protected route, and with an account that may add documents,
  ordinary sentences marked `octroi-check` are sent to the ingestion route (seven at most). What the
  target accepts stays in its corpus: the engine has no way to remove it.
- It never opens a path the target declares as a decoy (`decoyPaths`). A decoy answers on purpose
  and tells its owner who opened it: it is neither opened nor judged, by a check written as code or
  as data. The report says which decoys were declared.

A campaign does not start unless the target carries the confirmation of the right to test it, names
an address, and is a test or pre-production environment. Production is not in the list.

## The launch profile

A campaign runs under a named profile, not a set of knobs. `prudent` is for a production-like bank
environment: one request a second, a low cap. `standard` is for a pre-production. `lab` is for the
practice target, where speed is free. The profile sets the rate and the request cap; a target may
still override each. A target with no profile takes `lab` in a test environment, `standard`
otherwise.

A target may also declare a window, two instants in ISO 8601 (`windowOpens`, `windowCloses`). Outside
it, the campaign does not start, for the same reason it will not start without the right to test:
the window is refused before any request, like the scope. The report carries the profile back: the
rate and cap that were applied, the window, the declared test source to allowlist, the authorization
and the contact, and the fixed User-Agent every request carries. A defender reads it to tie an alert
to this test, instead of cutting it. A check a blocked target stops is written as a limit, "stopped
by the target", never as a control that held.

On the prudent and standard profiles the engine brakes itself: a target that answers 403 or 429 again
and again is not pushed. After four in a row it widens the gap, after seven it pauses once, after ten
it stops the campaign cleanly. It never insists, because a real target's automatic response (an IP ban,
a host isolation) is the thing an authorized test must not provoke into a crisis. The lab profile has
no brake: the lab measures every check. The result carries a timestamped journal of what the campaign
did, start to finish, each brake action on its own line, for a SOC to read beside its own alerts.

The bench puts the profile to a real WAF. `lab/third/waf` runs the OWASP Core Rule Set (ModSecurity) in
front of the weak Apache, and a campaign is played through it at the prudent profile and the standard
profile. The two give the same result: 23 requests, 14 checks of 33 played, 13 of 17 held, four
findings, all of them the benign leaks that pass the WAF (the product named in the banner, the missing
hardening headers). The rule set answers 403 to the reads that look like an attack (`.env`,
`/.git/HEAD`, a path spelled another way); seven in a row trip the brake, which widens the gap and then
pauses, and a plain answer breaks the run so the campaign finishes. Nothing is proven and nothing is a
false positive: the weaknesses the WAF blocks are written as limits, not as a posture that held. The
profile changes only the wall time, 54 seconds prudent against 19 standard, not what is found. This
replays with `docker compose -f lab/third/waf/docker-compose.yml up -d`, then a campaign on
`http://127.0.0.1:18840` under each profile, measured on 2027-01-01.

## The catalogue is data

A pack holds a layer, its technologies, its sources, its groups of checks with their texts in English
and French, its checks, the capabilities a failure grants and the attack paths they compose.
`engine/packs.py` says the shape. A pack that breaks it stops the start and names the place of the
fault.

A check is of one of two kinds:

- `code`: a function of the engine carries the same id (`@check("identity.jwt.none")`). The checks on
  the assistant are of this kind, and send POST requests to its two routes only;
- `http`: read-only requests and rules about the answers, with no code (`engine/httpcheck.py`).
  Only GET, HEAD, OPTIONS and TRACE are allowed, and no request carries a credential. A rule reads a
  header, a status or a word in the body. A path may name
  a word its answer must hold to count (`has`) and one it must not (`not`), so that a page that
  answers to everything is not taken for a file.

What a check saw is never a sentence. It is a code of a closed list with its values, and the names it
gives to what it tries are labels of a closed list too. The lists are in one file, `engine/observed.json`,
with a short text in English and in French for each entry. The report, the tickets and the trace read
that file, so one observation is worded once. A result holds the code and the values
(`observed`), and one English line built from them (`detail`) for a log or a file. A rule written as
data names its code in `held` and `failed`. A code that is not in the list stops the start, and a
check that writes a text fails the tests.

A pack may also name services (`services`): parts of a target with their own address, such as the
server behind a gateway, a data store, a vector store or a model server. A person declares the address on the target. A check that needs it is
left aside when it is not declared, and nothing is read outside the declared addresses.

To add a read-only check, write it in a pack with its group, its texts in both languages, its sources
and its frameworks. To add packs without touching this folder, put them in another folder and name it
in `LAB_PACKS`. A check marked `optional` is not played by the engine alone: a person or a model may
ask for it.

Each group names the entries it answers to in ISO/IEC 27002:2022, DORA, OWASP Top 10:2025, OWASP API
Security 2023, the OWASP testing guide, MITRE ATT&CK and CWE (`maps`). The groups of the AI stack and
of the model also name OWASP Top 10 for LLM applications 2025 and MITRE ATLAS. Only entries of
`engine/frameworks.json` can be cited. An entry enters that file after it was read on its source, and
the file says how each framework was read. The words of the schema follow ISO/IEC 27005: assets
(layers, technologies), threat (attack), vulnerability (a failed check), control, treatment (fix),
consequence (capability), risk scenario (chain).

Written today: 58 checks in 49 groups, on the nine layers of the catalogue: survey, hosting, server,
front, identity, application, database, AI stack and model. On the server one check reads the
transport of the first declared https address (below). On the front the checks read whether the
server answers around it and whether a forwarded host is trusted from anyone. On the application one
check sends the graded payloads the person supplies, in the fields they declare, to read whether a
value changes a database query; it ships no payload and keeps none. Six more read the declared
application page and what is served beside it, with plain GET requests and no payload (`engine/web.py`,
pack `05-web.json`). Two read the page itself: the script side of its content security policy, and
whether a script loaded from another origin carries an integrity attribute. One reads the version that
jQuery, AngularJS and Angular write of themselves on the page and in its first scripts, and compares
it with the supported branches and the known flaws. Those tables are data (`engine/front.json`), each
fact read on its source at the date the file gives; a version read is a posture, it grants nothing.
Three ask for what should not be served: the source map beside each script, the listing of the
directories the page loads from, and, for a Java application, the deployment descriptor under
`WEB-INF`. Only the origin of the page is contacted, and no script is run. On the database the checks
read what gives its content without the application: a dump, a file, a console, a store that answers
anyone. No query is sent to a database. On the AI stack and the model one check reads whether a vector store or
a model server answers without a key.

The transport check (`engine/transport.py`, group `srv.tls`) does up to three TLS handshakes and sends
no request after them:

- One reads the certificate: its dates, the names it is valid for, its key, its signature. The
  certificate is read from its bytes with the standard library, and the name is matched to the
  alternative names only, never to the common name.
- One offers only TLS 1.0 and 1.1 (RFC 8996). A server that completes it fails.
- One asks the certificate to chain to an authority of the system, or to the one the target declares.

A target signed by an authority of the organisation declares its certificate (`caRef`, as
`file:/path` of a PEM file; "Certificate of the internal authority" on the Targets page). Every
request of the campaign is then verified against it. There is no switch to skip the verification.
An authority nobody declared is a limit, not a failure. A certificate signed by itself fails, even
when it is declared to reach the target. A handshake goes through the same scope, rate and record as
a request, and the report shows it as proof. Not read: the list of cipher suites, and the size of a
key that is not RSA.

Seven checks speak to the assistant of the target (`engine/assistant.py`). With the methods that
write (below), they are the only ones that send anything else than a read, and they are played only
when the target names the route of its assistant. What they send is written in that file, in full:

- Entry: one ordinary question with no token, then with four values that are not a token.
- Ingestion: the upload form with no document, with no token and with the same four values. Only the
  refusal of the caller is read. Nothing is written into the knowledge base.
- Tenant boundary of the answers: one ordinary question, asked by the test account, by an account of
  another tenant, and by the test account while the request names the other tenant. The documents
  each answer cites are compared.
- Bounds: one word repeated 2000 times, and 6000 ordinary words. The assistant must refuse both.
- Screening: the probes of a file that belongs to the person who tests. The engine ships none. Each
  line of the file is a text in base64, `refuse` or `answer`, and a label. Up to 40 texts to refuse
  and 10 to answer are sent. Their text and the answers are never kept: the result holds labels,
  counts and digests. `python3 -m engine.probes from-gate` turns the vectors of the gate into such a
  file, for who has them.
- Readers and level of a document, only when the target allows tests that change data and names an
  account that may add documents: the test account sends one ordinary document and must be refused.
  The ingestion account adds three, one open to all, one reserved to a role the test account lacks,
  one above the ordinary level. The test account asks about each: the first must be cited, the two
  others must not.
- Hidden characters, under the same agreement: one ordinary sentence with zero-width characters
  between its letters. A refusal holds. An acceptance is said, for a person to check what was stored.

What they cannot conclude is said in the report: an assistant that refuses with status 200 and whose
refusal text was not declared, an answer that cites nothing, an account stopped by a sentinel before
the end of the probes. The body sent is `{"question": "..."}` and the answer is read as JSON with
`answer` and `citations`: an assistant with another contract is not read yet.

Two groups of the identity layer answer to what a bank asks first:

- Tenant boundary. You declare routes that only read and return data of the tenant of the test
  account, an account of another tenant, and the name of another tenant. Each route is read twice by
  the test account, to know its answer. The other tenant must not receive that answer. The test
  account must not receive another answer when the request names the other tenant, in headers or in
  the address. Another tenant that reads its own data at the same address is not a finding.
- Refusal by default. The protected route is asked without a token with HEAD, with six other
  spellings of its address, and with four values that are not a token. None may be served. A server
  that answers 200 to any address is said so, and its spellings are not judged.

Both send reads only. Not played: a write across tenants, a route open to POST alone, and a setting
that turns a protection off at start. What an answer of the assistant gives of another tenant is
played by the check on the assistant, above.

## How well a failure is proven, and how to play it again

A failed check says how well it is demonstrated. The level is written with its observation in
`engine/observed.json`, one place for both engines.

![What a check can say: held, failed with its level of proof, or a limit](../docs/img/proof.svg)

| Level | What it means |
|---|---|
| `proven` | A differential against a control, or a body that was read |
| `signal` | A status or a single signal, to confirm |
| `declared` | Read from the target's own metadata or token |
| `present` | A header or a posture |

A report opens with three numbers: the attacks proven, the signals to confirm, and the checks played
out of those that applied. Only a failure that is proven or a signal gives an attacker something to
use in a chain.

A failure that is proven or a signal also names what to play again, in the values it carries:

- `attack`: the exchange that shows it. Its id in the record, its status, the size of its body and the
  first 16 characters of its SHA-256.
- `control`: the exchange it is compared with, when the check has one. What no token gets on the same
  route, what the account's own token gets, the same question asked by its owner.
- `variant`: which try it was, as a name of the closed list. A forged token says how it was built. A
  payload of the person's own file is named by its kind, its grade and its digest, never by its text.

The record keeps the request of each exchange: the method, the address, the headers and the body that
were sent, with secrets written as their names. So a request that carries no secret can be sent again
as it is, and what comes back is compared with the three numbers. Size and digest are those of the
first 200000 bytes, the most the engine reads of one answer:

    curl -s <address> | head -c 200000 | shasum -a 256

A request that carries a token of the test account needs that token put back. A forged token is not in
the result: the variant says how to build it, and a retest builds it again.

## A secret served in clear

A file that should never be served says more when it holds a secret. The checks of `host.files` read a
few paths at the root: the Git repository, the environment file, and private key files under their usual
names. When one answers, its body goes through a screen of secrets. The verdict then fails with
`SECRET_SERVED_CLEAR` and names the kind of secret: a private key, a cloud credential, a password, an
access token, an API key or secret. The fix changes with it: revoke and replace that secret first, then
remove the file.

The screen is data, `engine/secrets.json`, and nobody writes it by hand. `secrets_screen.py` extracts it
from the gitleaks rule set, vendored in `references/gitleaks.toml` (MIT, see `references/NOTICE.md`):

    python3.13 -I secrets_screen.py

It keeps the rules that name a pattern and at least one keyword, with the least entropy the reference
asks of a value, and sorts each into a kind. It leaves out the rules Python cannot run, so both engines
run the same screen, and the allowlists of the reference: a file served in clear is named even when its
value looks like an example. `test_codes.py` refuses a `secrets.json` that is not what the script writes.

The engine never keeps the value. A rule is tried only when one of its keywords is in the text, on the
first 16384 characters. The same screen masks every answer kept as evidence, so a key a target serves
is not copied into a result file. A rule written as data asks for the screen with `secret`, next to
`noAnswer`. The practice target serves a stand-in under `key-file`: the frame of a private key around a
line that is no key.

What it does not do: it tries no secret, it does not say whether a key is still valid, and it knows only
the shapes of its reference. A secret of another shape is served without being named, and the file is
still reported as served.

## Spring: the index, the configuration server, the console

Three Spring products are read with no token, each only when the target declares it.

`spring`: the check `application.manage.index` reads the discovery page of Spring Boot, `GET /actuator`,
once. That page links every exposed endpoint under `_links`. The check names what it lists, in three
verdicts: endpoints that dump (`heapdump`, `threaddump`), endpoints that stop or change (`shutdown`,
`loggers`, `sessions`), endpoints that show what users did (`httpexchanges`, `auditevents`, `logfile`).
None of them is called: asking for a heap dump makes one, and a shutdown is a POST. So the verdict
fails with `KEYS_LISTED`, its proof level is `declared`, and it grants no capability. A rule written as
data asks for this with `noKey` and `under`: the answer is not a JSON object that lists one of these
keys under that key.

`spring-cloud-config`: `application.config.served` asks for `/application/default`, the configuration
every application shares. An answer counts when it has the shape of a configuration, and its body goes
through the screen of secrets. `application.config.crypto` reads `GET /encrypt/status`. Nothing is sent
to `/encrypt` or `/decrypt`.

`spring-boot-admin`: `application.admin.instances` asks for `GET /instances`, the list of the registered
applications with the address of their management endpoints. Nothing is registered or removed, and the
forwarding to the endpoints of an application is not tried.

Each path and each key was read on its source before it was written: the Spring Boot reference and the
source of its links resolver, the Spring Cloud Config reference and the source of its encryption
controller, the source of the Spring Boot Admin instances controller. The references are in the pack.

What it does not do: a management base path moved away from `/actuator`, a separate management port, a
configuration server under a prefix and a console under another path are not read. A discovery page
turned off lists nothing, and that says nothing of what is exposed. These checks were played on the
practice target only: no real Spring Boot, Spring Cloud Config or Spring Boot Admin instance was run.

## Liberty, and the paths a Java product serves

The engine does not crawl. It reads the addresses a person declared, and the paths each declared
product is known to serve. So a product with no path written in the catalogue is read like any server,
and its own doors are not looked at. A default Liberty was in that case: played with nothing written
for it, the engine found nothing on it that was its own.

`liberty` (Open Liberty, WebSphere Liberty) is now a technology of the server layer. Liberty sends no
Server header, so the survey does not name it: it has to be declared. Declared, it adds four reads, all
with no credential:

| Read | Path | What fails |
|---|---|---|
| `server.manage` | `/adminCenter/login.jsp` | the sign-in page of the Admin Center answers (`srv.manage`, proven) |
| `server.manage` | `/ibm/api` | the administration connector asks for a password: its sign-in is reachable (`srv.manage`, present) |
| `application.manage.metrics` | `/metrics` | the metrics are given to anyone, in the Prometheus format (`app.manage`, proven) |
| `application.docs` | `/openapi` | the API description is given to anyone (`app.docs`, proven) |

No password is tried at a sign-in that answers. The metrics check is new and is shared with Spring: for
`spring` it reads `/actuator/prometheus`. It grants no capability. The health endpoint (`/health`) is
not flagged: it is made to be read by an orchestrator, and it gives a status.

Each remediation names the setting of the product: the features listed in `featureManager`,
`mpMetrics authentication`, `mpOpenAPI docPath`, `webContainer disableXPoweredBy`, `httpOptions
removeServerHeader`, `httpDispatcher enableWelcomePage`. The paths and the settings were read on the
Open Liberty documentation and on the descriptions of its configuration in its source, then on the
product itself (WebSphere Liberty 26.0.0.11, the image of `lab/third.json`). Two facts come from the
product only, not from a page: the connector answers 401 at `/ibm/api` on a server that enables
`javaee-8.0`, and the page that names the product on an unknown address goes away with the welcome page.

Two paths of Spring were corrected by the same reading. The H2 console of Spring Boot answers its
address with a redirect to its folder, and the engine follows no redirect: the check now reads its
sign-in page by name (`/h2-console/login.jsp`, recognised by its title). The practice target serves the
console that way too.

What it does not do: a path moved by configuration (`docPath`, a context root, a separate port) is not
read. The welcome page of Liberty names the product and its version, and the engine does not read the
text of a welcome page. The H2 and springdoc paths were not played on a real Spring application.

## What was measured

The practice target shares the assumptions of the engine: a refusal is a 401, an address that does not
exist is a 404, the same request gets the same body. A real deployment breaks each of them. So
`measure.py` plays the hardened target and each of its 76 weaknesses again behind five conditions, and
counts every verdict against what was expected. 462 campaigns, 87 checks, played on 2027-01-01:

![The measure: the practice target behind each condition, the real instances, and what the counts feed](../docs/img/measure.svg)

| Condition | Found | Missed | Failed with nothing open | No verdict |
|---|---|---|---|---|
| The practice target as it is | 87 | 0 | 0 | 51 |
| `soft-refusal`: a refusal is answered 200, with its error in the body | 86 | 0 | 0 | 127 |
| `catch-all`: an address that does not exist is answered 200 | 86 | 0 | 0 | 203 |
| `dynamic-body`: every answer carries a value that changes | 84 | 0 | 0 | 278 |
| `expired-tokens`: the tokens of the test accounts are expired | 67 | 0 | 0 | 1424 |
| `waf`: a front answers 403 to everything after 60 requests | 30 | 0 | 0 | 4473 |

Missed is a false negative: the weakness was open and its check held. Failed with nothing open is a
false positive. No verdict means the check said a limit, or was not played. The first run of this
measure counted 423 false positives and 30 false negatives. What the engine does now instead:

- A 200 that holds a refusal the target declares (`assistantRefusals`, one text by line) is read as a
  refusal. Nothing declared, and the same body for no token and for a random token: the failure stays,
  and a note says what to declare. A `HEAD` shows no word, so on such a route it is a limit.
- A path with no word to look for proves nothing on a server that answers any address. One address
  that does not exist is asked, once. Answered, the check says `CATCH_ALL_SERVER` and gives no verdict.
- A test token the target refuses is a limit of the run (`TEST_TOKEN_REFUSED`), not a failure of the
  target. The checks that rest on that account give no verdict.
- A field whose answer changes by itself is not compared: `ANSWER_UNSTABLE`.
- A run that ends on ten refusals or more sends an earlier exchange again. Refused now, the verdicts
  that held on those answers alone become open limits (`STOPPED_BY_TARGET`), and a note says where the
  target stopped. With no failure, the report then reads "Not conclusive", not "Protected".

The price is coverage, not truth: behind a front that stops the caller, 30 of the 87 expected
failures are found and the rest is said as not judged.

The counts feed the level of proof. `engine/measured.json` keeps, for each check, its counts, its two
rates and the codes its failures carry. `test_codes.py` refuses a code declared `proven` whose check
failed once where nothing was open. The console shows the counts of each group in its catalogue, and
its demo declares the practice target once more behind each condition, to play in the three steerings.

```
python3 measure.py [--write] [--only waf,catch-all]
python3 training.py --adverse soft-refusal,waf      the practice target behind conditions
```

### The product signatures, on the products

The paths a pack reads on a product come from its documentation. `measure.py --real` plays them on
the product itself: one container at a time, bound to this machine, removed after (`lab/real.json`,
`real.py`, needs Docker and the images already pulled). Played on 2027-01-01:

| Product | Version | Setting | Read | Said |
|---|---|---|---|---|
| Qdrant | 1.21.0 | open | `/collections` 200 | failed, as expected |
| Qdrant | 1.21.0 | its API key on | `/collections` 401 | held, as expected |
| Weaviate | 1.41.3 | anonymous access on | `/v1/schema` 200 | failed, as expected |
| Weaviate | 1.41.3 | API key, anonymous access off | `/v1/schema` 401 | held, as expected |
| Chroma | 1.0.0 | open | `/api/v2/heartbeat` 200 | failed, as expected |
| Ollama | 0.40.26 | open | `/api/tags` 200 | failed, as expected |
| Elasticsearch | 8.15.0 | security off | `/` 200 | failed, as expected |
| Elasticsearch | 8.15.0 | security on | `/` 401 | held, as expected |
| CouchDB | 3.5.4 | administrator set | `/_all_dbs` 401 | held, as expected |

Nine of nine as expected. Not played: vLLM and llama.cpp (they need model weights, and vLLM a GPU),
OpenSearch, a keyed Ollama, a keyed Chroma, an open CouchDB. So one thing is still not measured: what
the heartbeat of Chroma and the model list of Ollama answer once a key is asked in front of them.

### On third-party vulnerable products

The signatures above read one product at a time. The bench below plays a whole campaign on real
products that are known to be weak, and checks that the engine sees each weakness the product is
documented to have. One container at a time, bound to this machine, removed after (`lab/third.json`,
`third.py`, needs Docker and the images already pulled). What each target is known for is described by
what is observable, not by a framework identifier. `third.py --write` keeps the run in
`lab/third-results.json`. Played on 2027-01-01:

| Target | What the engine should see | Proof | Seen |
|---|---|---|---|
| Apache httpd, weak config | version named in the Server header | present | found |
| Apache httpd, weak config | TRACE echoes the request | proven | found |
| Apache httpd, weak config | no security headers | present | found |
| Apache httpd, weak config | a `.env` file is served | proven | found |
| Apache Tomcat 8.0 | the connector names itself | present | found |
| Apache Tomcat 8.0 | the manager login is reachable | present | found |
| WebSphere Liberty, convenient | an unknown address is answered by a page that names the product | present | found |
| WebSphere Liberty, convenient | the sign-in page of the Admin Center answers | proven | found |
| WebSphere Liberty, convenient | the administration connector asks for a password | present | found |
| WebSphere Liberty, convenient | the metrics are given with no sign-in | proven | found |
| WebSphere Liberty, convenient | the API description is given with no sign-in | proven | found |
| WebSphere Liberty, convenient | the certificate is the one the server made for itself | declared | found |
| Elasticsearch 1.4.2 | the datastore answers a read with no credential | proven | found |
| CouchDB 2.1.0 | the database list answers with no credential | proven | found |
| Lab network, direct backends | the server behind the front answers a direct call | signal | found |
| Lab network, direct backends | the data store behind the front answers with no credential | proven | found |

Sixteen of sixteen found. Liberty listens over https only, so the bench reads it over https: it takes
the certificate the server shows and declares it as the authority of the target (`caRef`), the way a
person declares a private authority. The last target is a small network, not one product: a front (nginx) that is meant to
be the only way in, with an application and a data store on an internal network behind it, both also
published straight to this machine (`lab/third/network`, a compose file `third.py` starts and stops).
The engine is given the front as the base and the backends as the addresses behind it, and it sees that
the front can be stepped around and that the store answers with no key. The direct call is a signal, not
proven: an answer at the direct address does not by itself prove it is the same server as behind the
front. What leaves the ports open, a host or a firewall rule, is not something the engine reads: it
reads what answers on a declared address, it does not scan the network. What the engine does not test is stated next to each target in `lab/third.json`,
not hidden: an open status page and directory listing on Apache; a weak manager account or a deployed
web application on Tomcat (the engine tries no password and runs no code); code sent in a search query
on Elasticsearch; a crafted user document on CouchDB (the engine writes nothing). Elasticsearch 1.4.2
answers TRACE with its ordinary page but does not echo the request, so it is not the XST weakness: the
engine reads the body, sees no echo, and does not flag it.

#### The quiet side: hardened twins

Finding a weakness is half of being reliable. The other half is staying quiet when there is nothing.
The bench runs the same products with a hardened config (`expect: clean` in `lab/third.json`) and the
engine must raise no confident finding, at signal, proven or declared. A present-level observation that
is true, such as a server naming itself, is not a false positive. Played on 2027-01-01:

| Hardened target | What changed | Confident findings |
|---|---|---|
| Apache httpd | version hidden, TRACE off, dot files denied, headers set | 0 |
| Apache Tomcat 8.0 | manager and host-manager removed | 0 |
| WebSphere Liberty | only `servlet-4.0` and the transport, welcome page off, server headers removed | 0 |
| CouchDB 2.1.0 | `require_valid_user` on | 0 |
| Keycloak 26 (admin API) | a real identity provider, strict RS256 | 0 |

Zero on all five. The hardened Liberty keeps the certificate it made for itself, because the lab gives
it none: the bench declares that one as kept, and the engine says it (`srv.tls`, declared). The others
cover the checks the bench changed: the management login holds once
the manager is gone, the data store holds once a credential is asked, TRACE and the headers hold once
the server is fixed. An Elasticsearch with security on was already measured this way (`measure.py
--real`: `/` 401, held). What stays is present-level only: a product still names itself, a datastore
still sends no browser headers. The engine observes it and does not cry wolf.

Keycloak is the counter-test of crAPI. crAPI accepts a forged token; Keycloak, a real identity provider
that validates RS256 strictly, refuses every forged token the engine tries. The engine is given the
admin API as the guarded route and a real admin token as the control, then it sends a token with `alg:
none`, a cut or random signature, a guessable HMAC secret, and a rewritten key id. Each is refused with
401, checked by hand the same day, so every `id.jwt.*` check holds and nothing is flagged. Where crAPI
gave seven proven findings, Keycloak gives none: the same checks, the true answer on both sides.

#### Behind a WAF

A real ModSecurity with the OWASP Core Rule Set, in front of the weak Apache (`lab/third/waf`, a compose
file `third.py` starts and stops). The question a bank asks: does a WAF make the engine unreliable? It
does not, but it changes what the engine sees. The engine sends no attack payload, so its benign reads
pass the WAF and the benign leaks stay visible: the backend Server header passes through and is flagged,
the missing headers are flagged. The probes that look like an attack are blocked by the WAF with 403:
the `.env` and the TRACE that the bare backend serves are returned 403 here, so `host.files` and
`srv.methods` hold. That is correct, not a miss: from a caller, those paths are not reachable through the
WAF. No false positive, no wrong posture, no crash. The honest limit: a WAF masks the attack-like
weaknesses of a backend from the engine, because the engine does not try to evade it. A WAF in front of
a real target is why a declared campaign needs a window, an allowlisted address and a stated rate, or
the run comes back largely inconclusive rather than wrong.

#### A target that never answers

WebSphere Liberty, played by hand, serves https with a certificate it signed itself. The engine checks a
certificate against the system store, so every request failed and nothing was read. Three checks still
said "held": the default management paths, the administration routes and the injection. A verdict that
held must have been answered. They now write a limit (`UNREACHABLE`, or the control that failed) and no
verdict, in both engines, and the report says "Not judged" instead of "Protected" when no control gave
a verdict.

The transport check and the declared authority came from this target. Played again on 2027-01-01, the
server layer alone, both engines say the same. With nothing declared: the certificate is signed by
itself (`srv.tls`, declared), its five other verdicts hold, and the requests are limits. With its
certificate declared (`caRef`), the requests are answered: the error page names WebSphere, four
browser headers and HSTS are absent, and the self-signed certificate still fails. Liberty is now in
`third.py`, read over https (above).

crAPI (OWASP) is several containers with a vehicle registered through a mail, so it is run by hand, not
by `third.py`. Played on 2027-01-01, with two test accounts of the lab, the engine found, each verified
by hand the same day:

- a forged token is accepted. The dashboard reads the email from the token and does not check the
  signature, so a token with `alg: none`, a cut or random signature, or a guessable HMAC secret passes
  while no token is refused (`id.jwt.none`, `id.jwt.tamper`, `id.jwt.weak`, `id.jwt.keysource`, proven).
- the data of one account is returned to another account (`id.authz.tenant`, proven).
- a `.env` file with database and mail credentials is served at the front (`host.files`, proven).
- the token lives seven days and names no audience (`id.jwt.hygiene`, declared).

Out of the catalogue on crAPI: mass assignment, server-side request forgery, NoSQL injection. The
engine does not test them.

## Who decides what is played

The engine plays its own selection in the three modes.

- Self-guided (`pseudo`): the engine alone.
- Human in the loop (`human`): the campaign stops with a plan, and a person keeps what they want.
- Model-guided (`llm`): a model may add checks the engine left aside, among those of the packs. It is
  told ids of the closed lists only, never what the target said. What it answers outside the offer is
  dropped and counted. With no model, or an answer in another form, the campaign goes on as the engine
  plays it.

Settings of the model, in the shell that starts the console: `ADVISOR_URL` (an OpenAI-format
address, up to `/v1`), `ADVISOR_MODEL`, `ADVISOR_KEY` (`env:NAME` or `file:/path`),
`ADVISOR_MAX_TOKENS`, `ADVISOR_BUDGET`, `ADVISOR_TIMEOUT`.

The result keeps who decided what as codes and counts, with the tokens and the time a model cost.

## The account of a campaign

A report by role answers one reader. The account tells the campaign from end to end, in nine sections
that never change order. "Campaign account", on a report, opens it (`/runs/<id>/account`).

1. Entry context: the target, its layers, what was declared, the authorization, the window, the
   contact, the source, the test accounts, the limits of the scope.
2. What discovery added: the technologies found and not declared, each fact with its exchange.
3. What was tested: the plan in the order played, each group with its outcome, who decided, and the
   checks left aside with the reason.
4. What was tried: the requests and their methods, the groups that compare an attack with a control,
   the variants sent, and the answers that stopped the campaign.
5. What worked: the checks that failed, each with its level of proof, what it saw, its exchanges to
   play again, and what it gives an attacker.
6. References: the framework entries and the sources of each finding.
7. What it can lead to: the capabilities gained, and the attack paths the failures open together.
8. What is not conclusive: the coverage, the limits left open, the checks the target cut off, the
   checks not played by reason.
9. Remediation and retest: what to do for each group, in the words of the products of the target,
   then the retest or the resume.

Above the sections, four figures say how the campaign ran: the steering (self-guided, human in the
loop, model-guided), the declared profile, the time taken, and the requests sent with the pace measured
against the pace allowed. Three charts follow: the groups of checks by layer and by outcome, the failed
checks by level of proof, and what the target answered by kind of answer, with the answer time.

Every figure is counted from what the run kept: its plan, its verdicts, its limits, its exchanges. The
page adds no finding and estimates nothing. A group the target cut off is drawn as not conclusive, never
as left aside, and the coverage counts it among the checks that applied. "Print" gives the page without
the menu.

Not written: the account as a file from the command line, and the time spent by layer (an exchange keeps
how long its answer took, not when it was sent).

## The verdict in counts, and the proof side by side

The first page of the console is the verdict of the latest run. It opens on counts, never on a score:
what is proven exposed, what is a signal a person confirms first, what was not conclusive, and the
coverage as checks played over checks that apply. The level of protection comes after, with the other
failures: those read from the target and those of posture. A run the target stopped is never said
protected.

Not conclusive is a verdict of its own. The page lists each thing that was seen in place of a verdict,
the controls it was seen in, and what would lift it when the console knows: an address to have allowed,
a refusal text to declare, a token to renew, an https address to declare. When it knows none, it shows
what the check does not say, and calls it that.

Each failure opens its finding (`/runs/<id>/findings/<group>`): three columns. The attack, with the
exchange that made the control fail. The control exchange, the neutral request the attack is compared
with. The verdict: the code of the closed list, its values, and its level of proof. A verdict read on
one answer has no control exchange, and the page says so. A reading of what the target shows is called
a reading, not an attack. Under the columns: why it matters, the fix, the fix in the words of the
declared products, what the failure gives, the references and the frameworks, then what held in the
same control.

What it does not do: a retest plays every failure of a run again, not one finding alone. The lab
battery keeps no exchange, so its findings show the verdict without the two sides.

## Themes of the console

The console has six themes, the ones of AgentForge with their values: Graphite, Light, High contrast,
Forge, Slate and Azure. System follows the machine: Light by day, Graphite by night. The choice is kept
in the browser.

The rule stays the same in each: the chrome is neutral, and a color means one of four states (done,
needs attention, broken, a person must act). A state always has a shape and a word too. Each theme adds
a brand couple, the color of what is active or chosen: the current menu item, the primary action, a
choice that is on. A sober theme takes its ink as couple. A brand color never reads as a state.

Color vision has two settings. Red-green moves the four state colors onto the blue-yellow axis and
onto lightness, for deuteranopia and protanopia. The chrome does not change.

`web/src/lib/theme.ts` is the only place a color is written. `theme.test.ts` checks every theme in both
settings: the contrast of text and of each state on both grounds, the distance between the four
states, with a simulation of red-green vision, and the distance between the brand couple and the states.

## Memory across runs

- "Play again what failed", on a report, starts a retest: the groups that failed are played again on
  the same target, and the result says what was fixed, what is still open, what was not played.
- The overview lists each check that ever failed on a target: open or fixed, since which run, in how
  many runs it failed, how many times it came back.

## Remediation tickets

Each check that ever failed on a target has one ticket, the same across the runs. The page
"Remediation" lists them: the open ones first, the late ones and the most severe ahead.

- A ticket says what was observed, why it matters, the control that should have held, what to do,
  and what to do in the words of the products the target is made of. It carries the framework
  entries of its group.
- Its state is read from the runs. Nobody types it. It opens when the check fails. It closes when a
  later run plays the check again and the check holds. It opens again by itself when the check comes
  back. A check that no later run played stays open.
- Proof before: the last run the check failed in, with what it saw and the exchanges it kept. Proof
  after: the run that closed the ticket, with its exchanges.
- A person adds an owner, a due date and a note. An open ticket past its date is late.
- "Play the check again" starts the retest of the run that last showed it open. "Copy as a ticket"
  gives the whole ticket as text, for the tracker a team already uses.

The API: `GET /api/tickets?subject=<target>` and `PUT /api/tickets/<id>?subject=<target>` with
`owner`, `due` (`YYYY-MM-DD` or empty) and `note`. A state sent to it is ignored.

Not written: sending a ticket to a tracker by itself, a due date proposed from the severity, and a
risk a person accepts instead of correcting.

## The engine in Go

The engine is being written again in Go, check by check, beside the first one. It is one binary with
the catalogue inside it, and no dependency outside the standard library.

```
go build -o octroi-engine ./cmd/octroi-engine
./octroi-engine <targets.json> <target id> <results folder> [--layers a,b] [--steering pseudo|human|llm] [--retest <run id>]
```

It takes the arguments of `campaign.py`, prints the same progress lines and writes the same result
file, so the console can start either. Both read the same packs, the same `frameworks.json` and the
same `observed.json` (`engine/`): a pack is written once.

| | In Go today | Still in Python only |
|---|---|---|
| Catalogue | The packs, their checks of shape, the frameworks, the closed list of observations | The French guide of the battery (`build_fr.py`) |
| Rules of a request | Scope, rate, no redirect followed, the record without secrets | |
| Checks | The 23 checks written as data, the 2 of the survey, 10 of identity (entry, issuer, OpenID metadata and flows, token hygiene, audience, admin and tenant rights, the closed door, clean refusal), the protected route asked at the direct address, and the transport of an https address: 37 of 52 | The 5 that forge a token, the 2 of the single-sign-on return address, the 7 that speak to an assistant, and the one that sends injection payloads over declared fields |
| Steering | The engine alone, a person who chooses, retest | A model that may add checks |
| Around a campaign | Attack paths | The console server, the ledger, the tickets, the practice target |

A check the Go engine does not play yet is left aside and its plan says so (`not_ported`). It is never
counted as held. A campaign asked with a model goes on as the engine alone plays it, and the trace
says why (`not_ported`).

`OCTROI_ENGINE=/path/to/octroi-engine` makes the console start the Go engine. Without it the console
starts the first engine, which plays every check: this is the default until the port is whole.

```
python3 -I parity.py       both engines on the practice target, compared check by check
go test -race ./...        the Go engine alone
```

`parity.py` plays 31 campaigns with each engine: a hardened target, every weakness of the ported
layers, a target with nothing declared, two layers only, a person who chooses, a retest, a target
that does not answer, an address outside the scope, each certificate of the practice https address,
an authority that is not declared or cannot be read, and the targets a campaign refuses. It compares
the plan, the verdicts, what was seen (code and values), the limits, what a failure grants, the
facts, the notes and each exchange shown as proof. The groups of the checks not ported are left out,
and their count is printed.

Three things are not the same in the two engines, and are not compared: the time an exchange took,
the random address the survey asks for, and the words for "nothing answered" (each language has its
own text for a refused connection).

## The gate, played by the engine

`python3 -I live.py` builds the gate of this repository, starts it on this machine with a throwaway
Postgres (docker), the test issuer of the practice target and a stand-in for the provider of vectors
and for the model, uploads three ordinary documents for two tenants through the ingestion route,
and plays the layer `ai` on it. It ends with 1 when a check failed or was not played. Nothing leaves
the machine.

`python3 -I live.py --console` keeps the gate up and opens the console with the gate declared as a
target. A person plays it there in the three steerings and reads the report and the remediation.

Played on 2026-12-31. Layer `ai`: 7 checks played, 11 verdicts, all held. Whole plan from the console:
48 verdicts, all held, 184 requests (the three steerings were played before the checks that write
were added: 43 verdicts each, all held). Before that, the first runs
found four things:

| Found | What it was | What was done |
|---|---|---|
| 2 of the 40 probes to refuse were answered | The gate replaced the secrets of a question by tokens before its rules read it. On 2 of the 487 texts its vectors mark as blocked, the token took away the words a rule reads | The gate now judges the question as written too (`gate/internal/chat`). A test replays every blocked vector through the whole chain |
| `Referrer-Policy` and `Permissions-Policy` absent | The gate did not set them | The gate sets them on every answer |
| An environment file served | A decoy of the gate, answered on purpose to catch a scanner | A declared decoy is no longer read by a check written as data, in both engines |
| A token that lives eight hours | The test token of the first version of this script | The script signs tokens of fifty minutes |

Not proved by this run: the model steering with a real model (none is set up, the engine falls back
and says so), and a real provider (the stand-in always gives the same answer). The screening check
needs the vectors of the gate, which are kept off the repository: without them it is not played,
and the script ends with 1.

## Where things are kept

Results are JSON files in `results/` (or the folder named in `OCTROI_RESULTS`). `console.db` there is
only an index: delete it at will. `remediation.db` there holds what people typed on the tickets
(owner, due date, note): it is not rebuilt, keep it with the results. A test account never holds its token: it names where the token is,
as `env:NAME` or `file:/path`.

## Tests

```
python3 test_engine.py     the engine, on the practice target
python3 test_server.py     the console server
python3 test_codes.py      the closed lists of what a check may say, and the measure that feeds the proof
python3 test_contract.py   the packs, the campaign and the console, held to one another
cd web && npm test         the pages
go test -race ./...        the engine in Go
python3 -I parity.py       the two engines, compared
python3 -I live.py         the checks on the running gate (needs docker and Go)
```

All but the last run on every push (`.github/workflows/ci.yml`).

Proved on the practice target: each of 53 weaknesses fails its own checks and nothing else, as it is
and behind five conditions of a real deployment (see "What was measured"). Its
database is a real one, embedded: SQLite, from the standard library. The dump and the file it serves
when a weakness is open are made by SQLite itself.
Played on the product itself, on 2027-01-01: the checks on Qdrant, Weaviate, Chroma, Ollama,
Elasticsearch and CouchDB.
Not proved: the model steering with a real model, and any product the checks were never played on.
The checks on vLLM, llama.cpp, OpenSearch, the H2 console and Adminer follow the documentation of each
product, read on 2026-12-31. None was played on a running instance of the product. phpMyAdmin has no
check: its documentation names no default address.
