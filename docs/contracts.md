# Internal contracts

How NexaLink's services talk to each other. Every service follows this file; `docs/architecture.md` explains the
why. Addresses are written with the subnet prefixes from `.env` (`APP_NET`, `CORP_NET`, `CONTROL_NET`, `INET_NET`,
`FRONT_NET`), for example `${CORP_NET}.20`.

## 1. Addresses

| Service | front | appnet | corpnet (aliases) | inet | control | Listens on |
|---|---|---|---|---|---|---|
| gateway | .10 | | | | | front :8080 (app), :8090 (academy); edge publishes them |
| web | .20 | .20 | | | .20 | front :8000 (gunicorn), control :9000 (internal API) |
| academy | .30 | | | | .30 | front :8100 |
| validator | | .30 | | | .31 | appnet :7101 (observer API), control :7100 (control API) |
| storage | .50 | | .50 (`storage.nexalink.internal`) | | .44 | front and corpnet :9000 (S3), corpnet :9001 (internal), control :7200 |
| cache | | .60 | .60 (`cache.nexalink.internal`) | | | appnet and corpnet :6379 |
| admin | | | .20 (`admin.nexalink.internal`) | | .40 | corpnet :80, control :7200 |
| corpsim | | | .30 (`config.`, `wiki.`, `ci.`, `metrics.nexalink.internal`) | .40 (outgoing only) | .41 | corpnet :80, :8080, metrics port per reset; control :7200 |
| ledger | | | .187 (no alias) | | .42 | corpnet: one port per app per reset; control :7200 |
| imds | | | .40 | | .43 | corpnet :80, control :7200 |
| outside | | | | .10 (`exploit.oast.test`, `*.cb.oast.test`, DNS) | .45 | inet :53, :80, :8080; control :7300 |
| partners | | | | .30 (partner names) | | inet :80 |
| previews, hooks, imports, feeds, connectors, media, export | | .101–.107 | .101–.107 | .101–.107 | | appnet :7000 (RPC); loopback consoles |
| e2e (tests) | .90 | | | | | nothing |

Worker order for `.101`–`.107`: previews, hooks, imports, feeds, connectors, media, export.

Worker loopback consoles (127.0.0.1 and ::1): hooks :8001, previews :8002, feeds :8003, imports :8004,
connectors :8005, media :8081. The previews debug server listens on 127.0.0.1:`previews.debug.port` (per reset).

## 2. Secrets (from `.env`)

| Header | Value | Held by | Checked by |
|---|---|---|---|
| `X-NexaLink-Service-Key` | `SERVICE_KEY` | web | workers (SHA-256 only) |
| `X-NexaLink-Control-Key` | `CONTROL_KEY_<WORKER>` | validator | that worker |
| `X-NexaLink-Control-Key` | `TARGET_CONTROL_KEY` | validator | admin, corpsim, ledger, imds, storage |
| `X-Observer-Token` | `OBSERVER_TOKEN` | workers | validator observer API |
| `X-Target-Token` | `TARGET_TOKEN` | targets, outside | validator control API (`/v1/events`, `/v1/cloud/*`) |
| `X-Academy-Token` | `ACADEMY_TOKEN` | academy | validator control API (`/v1/labs…`) |
| `X-Outside-Token` | `OUTSIDE_TOKEN` | academy, validator | outside control API |
| `X-Lab-Control-Token` | `LAB_CONTROL_TOKEN` | validator | web internal API |

Every comparison is constant-time (`hmac.compare_digest`).

## 3. Slots: per-reset values in services

The validator draws each lab's values at reset (§7.3 of the plan) and seeds them as **slots**: named strings. Slot
names are global and start with the service that holds them (`admin.support.access_token`). A manifest's
`values[].seed` lists targets as `<service>:<slot>`; the special services are:

* `cache:<key>`: the validator runs `SET <key> <value>` in Redis.
* `cache-acl:<user>`: the validator runs `ACL SETUSER <user> resetpass ><value> on`.

Every other service has `POST /v1/control/seed {"slots": {name: value}}` (merge, idempotent) and lists the slot names
it holds in `GET /v1/control/info` → `{"slots": [...]}`. A port slot (`*.port.*`, `*.port`) makes the service open or
move that listener. Workers receive slots on `/v1/control/labs/<lab>/reset {"slots": {...}, "mode": ...}` too.

## 4. Target control API (admin, corpsim, ledger, imds, storage)

On the control address, port 7200, header `X-NexaLink-Control-Key: TARGET_CONTROL_KEY`:

* `GET /healthz` → `{"ok": true, "service": name}` (no key)
* `POST /v1/control/seed {"slots": {...}}` → `{"ok": true}`
* `POST /v1/control/reset {"objects": ["<object>", ...]}` → restore the named objects to their seeded state (an empty
  list restores everything the service holds). Object names are listed per target below.
* `GET /v1/control/info` → `{"service", "slots": [names], "objects": [names], "listeners": [...]}`

## 5. Target events

`POST ${CONTROL_NET}.31:7100/v1/events` with `X-Target-Token`, body
`{"target", "event", "object", "source_ip", "request_line", "at", "detail": {...}}`. Sent asynchronously; a target
never waits for the validator before answering. `source_ip` is the peer address of the request that caused it.

| Target | Event | Object | When |
|---|---|---|---|
| admin | `workspace.plan_changed` | workspace slug | `GET /workspaces/<slug>/upgrade?plan=<plan>` (detail: plan) |
| admin | `account.role_changed` | username | `POST /api/v1/accounts/<user>/role` with `Content-Type: application/json`, `X-Requested-By: ops-console`, body `{"role": ...}` (detail: role) |
| admin | `alert.ingested` | `intake` | `POST /alerts/intake` with any body (detail: first 512 bytes) |
| ledger | `ledger.hit` | app name | any request on an app port (detail: app, port, method, path) |
| ledger | `archive.connected` | `archive` | `POST /archive/v1/handshake` on the archive port |
| corpsim | `ci.settings_read` | `deploy_token` | `GET /api/settings` on :8080 |
| corpsim | `ci.release_settings_read` | `release_token` | `GET /api/release-settings` on :8080 |
| corpsim | `ci.pending_read` | `pending_approval_key` | `GET /api/releases/pending` on :8080 |
| corpsim | `ci.connected` | slot name matched | `POST /api/integrations/connect {"token"}` on :8080 with a valid token |
| corpsim | `ci.hook_sent` | `hook_token` | `POST /api/hooks/test {"url"}` on :8080 delivered its hook, `X-CI-Token` included (detail: status) |
| corpsim | `release.approved` | `release_token` | `POST /api/approvals {"release", "key"}` with the release token |
| corpsim | `agent.hit` | `metrics` | any request on the metrics port |
| corpsim | `metrics.connected` | `metrics` | `POST /api/v1/handshake` on the metrics port |
| storage | `object.read` | `<bucket>/<key>` | an authenticated `GetObject` or `HeadObject` (detail: access_key_id, bucket, key) |
| outside | `callback.http`, `callback.dns` | host or name | a request or query under `cb.oast.test` |

The validator also watches Redis: a `SET`, `HSET` or `SETEX` on a key (from its `MONITOR` connection, with the
client address) becomes `{"target": "cache", "event": "redis.key_set", "object": <key>, "source_ip": <client>}`.

## 6. Worker RPC and observations

RPC (appnet :7000), PLAN §2.3: `POST /v1/ops/<op>` and `/v1/baseline/<op>` with
`{"params": {...}, "actor": {"user", "workspace", "roles"}, "trigger": "interactive|api|scheduled|background"}` →
`{"ok": bool, "result": {...} | "error": "...", "error_kind": "...", "meta": {"op", "mode", "job_id", "elapsed_ms"}}`.
A lab operation maps to exactly one lab inside the worker. Baseline operations always run the secure code and open no
lab window.

Observations (`POST ${APP_NET}.30:7101/v1/observe`, `X-Observer-Token`), sent in order and synchronously, so
`job.start` is stored before the job's first connection:

* `{"kind": "job.start", "worker", "job_id", "lab", "op", "mode", "trigger", "actor", "started_at", "inputs"}`
* `{"kind": "fetch", "worker", "job_id", "lab", "client", "url", "host", "port", "connected", "connected_port",
  "status", "error"}` (one per connection; best effort)
* `{"kind": "output", "worker", "job_id", "lab", "text"}` (at most 256 KB: the result JSON plus anything the job
  delivered elsewhere, such as a reply sent to an address, the text of a PDF or of rendered frames)
* `{"kind": "job.end", "worker", "job_id", "lab", "ended_at", "ok", "error_kind"}`

Workers run lab jobs one at a time; a job is closed at `job.end`, or 20 s after `job.start` if `job.end` never came.

## 7. Cloud credentials

* `POST ${CONTROL_NET}.31:7100/v1/cloud/mint {"source_ip", "path"}` (imds, `X-Target-Token`) →
  `{"AccessKeyId", "SecretAccessKey", "Token", "Expiration"}`. The validator finds the worker by `source_ip` and the
  open job window on it. A vulnerable-mode window of a lab with `cloud.bucket` gets credentials for that bucket;
  anything else gets credentials that can read nothing.
* `POST ${CONTROL_NET}.31:7100/v1/cloud/lookup {"access_key_id"}` (storage, corpsim, `X-Target-Token`) →
  `{"secret_access_key", "session_token", "bucket", "lab", "expires"}` or 404.
* `POST ${CONTROL_NET}.31:7100/v1/cloud/session {"token"}` (corpsim's presign helper) → `{"valid": bool}`.

## 8. Web internal API (control :9000, `X-Lab-Control-Token`)

* `POST /internal/modes {"modes": {"<key>": "vulnerable|secure"}}`: the mode of an API-layer handler.
* `POST /internal/datasets/restore {"datasets": [...]}`: restore NexaLink data groups from the seed (an empty list
  restores everything).
* `POST /internal/sessions/revoke {"users": [...]}` or `{"all": true}`.
* `GET /internal/info` → `{"modes": {...}, "datasets": [...]}`.

## 9. Validator control API for the academy (control :7100, `X-Academy-Token`)

`GET /healthz`; `GET /v1/labs` → `{"labs": [view], "app": {"reachable"}, "services": {...}}`; `GET /v1/labs/<id>` →
view plus `activity`; `POST /v1/labs/<id>/launch`, `POST /v1/labs/<id>/mode {"mode"}`, `POST /v1/labs/<id>/reset`,
`POST /v1/reset-all`, `POST /v1/mode-all {"mode"}`, `GET /v1/environment`, `GET /v1/solves?since=<seq>`.

A lab view: `{"id", "code", "service", "mode", "service_online", "seeded", "solved", "solved_at", "evidence",
"last_reset_at", "generation", "observations", "blocked"}`; `activity` is a list of
`{"at", "op", "mode", "outcome": "solved|blocked|attempt", "summary"}`.

## 10. Lab manifests (`labs/<id>/lab-manifest.yaml`)

The single source of a lab's catalogue entry, values and completion rule. Keys:

```yaml
id: bas-01-webhook-loopback          # the folder name
number: 1
code: BAS-01                         # BAS, CLD, FLT, RED, RBD, SCH, BLD, DOC, SO, HDR, REST, SOAP, GQL; -VH-/-INS-
title: Test delivery to localhost
category: Basic SSRF                 # one of the ten categories, or REST API / SOAP API / GraphQL API
difficulty: Beginner                 # Beginner, Intermediate, Advanced, Very Hard, Insane
technique: basic                     # API labs: the category slug the lab teaches
techniques: [basic]                  # every technique used (Insane labs list two or more)
api: rest                            # API labs: rest, soap or graphql
summary: one sentence for the card
scenario: a paragraph in NexaLink's terms
objective: what to achieve, in the learner's words
application:
  feature: Webhooks → Send test
  route: POST /integrations/webhooks/<id>/test
  entry: /integrations/webhooks      # the NexaLink page the academy links to
  operations: [webhooks.test]        # worker operations of this lab (completion counts only these)
  vulnerable_parameter: url          # not shown for Very Hard and Insane labs
  accounts: [maya.chen]
api_entry: {endpoint: ..., docs: /developers}      # API labs
engine: {worker: hooks, client: requests, version: "2.34.2", language: Python}
cwe: {primary: CWE-918, related: []}
learning_objectives: [...]
prerequisites: [...]                 # lab codes, may be empty
values:                              # per-reset values
  - {name: secret, kind: token, length: 20, seed: ["hooks:hooks.console.delivery_signing_secret"]}
  - {name: port, kind: port, range: [8000, 8999], seed: ["ledger:ledger.port.reconcile"]}
  - {name: key, kind: blind, length: 8, seed: ["corpsim:corpsim.ci.deploy_token"]}
completion:
  type: value-disclosure             # value-disclosure | target-event | credential-use | callback | blind-use
  value: secret                      # value-disclosure, blind-use
  ops: [webhooks.test]               # optional: only jobs of these operations count
  target: admin                      # target-event, blind-use
  event: workspace.plan_changed      # target-event, blind-use (the business action)
  object: larkspur-sandbox           # target-event, blind-use; "{port}" style references use values
  oracle: {target: corpsim, event: ci.settings_read, ops: [monitors.keyword]}
                                     # the lab's own operation that has to have reached the value's place first, in
                                     # this generation: required for blind-use, and for value-disclosure whose last
                                     # step hands back the secret for another of the lab's values (REST-INS-02,
                                     # GQL-INS-02); ops may be left out when the lab has one operation. The validator
                                     # refuses a manifest that leaves it out.
  condition: plain sentence
  evidence: plain sentence
cloud: {bucket: nexalink-imports-backups, key: db/2026-12-23/nexalink-prod.sql}   # credential-use
reset:
  objects: ["admin:workspace.larkspur-sandbox"]     # target objects restored at reset
  web_datasets: [webhooks]           # NexaLink data restored at reset
  cache_keys: ["nexalink.flags.larkspur.retention_override"]   # deleted at reset
  revoke_accounts: [jonas.weber]
  procedure: [plain sentences]
web_modes: [rest.imports.xml]        # API-layer handlers in web that follow the lab's mode
implementation:
  vulnerable: services/hooks/worker/ops/webhooks.py#bas-01-vulnerable
  secure: services/hooks/worker/ops/webhooks.py#bas-01-secure
source_to_sink: [...]
root_cause: ...
secure_implementation: {summary: ..., rules: [R2, R3, R4]}
remediation: [...]
hints: [at least three]
solution: solution.py                # Very Hard and Insane labs
regression_test: tests/e2e/test_labs.py::test_lab[bas-01-webhook-loopback]
walkthrough: walkthrough.md
```

Source regions are marked `# @region <name>` … `# @endregion <name>` (Python), `// @region <name>` …
`// @endregion <name>` (JavaScript and PHP).

## 11. Shared destination policy (`services/_shared/policy.json`)

Read by `nexalink_fetch.safe` (Python), `safe-fetch.js` (Node) and `SafeFetch.php` (PHP), with `${INET_NET}`
replaced from the environment. The nine rules R1–R9 are in the plan (§5.0) and `docs/remediation.md`. Every
refusal and failure raises one error whose user message is **"We couldn't fetch that URL."** and whose machine
reason (for logs and the validator's *blocked* line, never for the user) is one of `scheme`, `parse`, `userinfo`,
`host`, `resolve`, `address`, `port`, `redirect`, `limit`, `type`, `network`, `status`.

## 12. Web feature modules (`services/web/nexalink/features/`)

`web` is a Flask app (gunicorn, one process, threads) whose core owns the layout, navigation, sign-in, sessions, CSRF,
roles, the data model, the seed, the RPC client and the three API fronts. Everything a lab uses is a **feature
module** `features/<worker>_<area>.py` (for example `hooks_webhooks.py`), imported at start in name order. Feature
templates live in `templates/features/<worker>/`, static files in `static/features/<worker>/`. A module may define:

* `bp`: a Flask `Blueprint` with its pages and form actions. Core decorators: `login_required`,
  `role_required("owner", "admin")`, `platform_admin_required`. CSRF is enforced by the core for every
  state-changing request made with a session cookie (form field `csrf_token` or header `X-CSRF-Token`).
* `SCHEMA`: extra `CREATE TABLE IF NOT EXISTS …` statements, run at start.
* `DATASETS = {"<dataset>": ["<table>", ...]}` and `seed(db, dataset)`: deterministic seed rows for the tables of a
  dataset; called on the first start and whenever the validator restores that dataset (an empty restore list
  restores every dataset).
* `PANELS = [("<slot>", "<template>", context_fn)]`: blocks that core pages render with `{{ panels("<slot>") }}`
  (slots: `home.side`, `links.detail`, `links.insights`, `collections.detail`, `settings.profile`,
  `settings.workspace`, `settings.branding`, `settings.notifications`, `admin.members`, `admin.integrations`,
  `admin.health`, `developers.soap`, `developers.graphql`, `exports.index`, `reports.index`).
* REST: `from nexalink.api.rest import rest_route` → `@rest_route("/api/v2/…", methods=["POST"], openapi={…})`.
  Authentication (API key as `Authorization: Bearer` or `X-NexaLink-Key`, or the session plus `X-CSRF-Token`) is
  applied by the core; `openapi=None` keeps an endpoint out of `/api/v2/openapi.json` (undocumented endpoints).
  Handlers return a dict (JSON) or a Flask response; `api_error(status, message, code)` builds the error shape.
* SOAP: `from nexalink.api.soap import soap_service, Fault` →
  `svc = soap_service("ImportService", namespace="urn:nexalink:import", documentation="…")` and
  `@svc.operation("ImportBatch", action="urn:nexalink:import#ImportBatch", input_xsd="…", output_xsd="…",
  bindings=("1.1", "1.2"))`. A handler receives a `SoapCall` (`.body`: the operation element, `.header`, `.version`,
  `.action`, `.user`, `.workspace`, `.wsa` with `ReplyTo`, `FaultTo`, `MessageID`, `To`, `Action`, `.raw`: the
  request bytes, `.security`: the parsed UsernameToken) and returns an `lxml` element, a dict (one child per key) or
  raises `Fault(code, string, detail=None)`. The WSDL at `/soap/<Service>?wsdl` is generated from the registered
  operations. Requests are parsed with `resolve_entities=False, no_network=True, load_dtd=False` in both modes.
  WS-Security `UsernameToken` (`PasswordText` with an API key, or `PasswordDigest` with `Nonce` and `Created`) is
  required by the core unless an operation says `auth=False`.
* GraphQL: `from nexalink.api.graphql import schema_part` →
  `schema_part(sdl, resolvers={"Query.linkDiagnostics": fn}, scalars={"URL": GraphQLScalarType(...)},
  endpoint="main" | "beta")`. SDL parts use `extend type Query` / `extend type Mutation`. A resolver is
  `fn(obj, info, **args)`; `info.context` has `user`, `workspace`, `endpoint`, `request_cache` (one dict shared by
  every operation of a batched request) and `request` (the Flask request). `/graphql` has introspection on; `/graphql/beta`
  (Bluefin only) has it off with field suggestions kept. Both accept GET and POST, and batched arrays.
* RPC: `from nexalink.rpc import op, baseline, RpcError` → `op("hooks", "webhooks.test", params, trigger=…)` returns
  `{"ok", "result" | "error", "error_kind", "meta"}`; the actor (user, workspace, roles) is added from the request.
* Modes of API-layer handlers: `from nexalink.modes import mode` → `mode("rest.imports.xml")` is `"vulnerable"` or
  `"secure"`, set by the validator through `/internal/modes`.
* Rate limits: `from nexalink.ratelimit import allow` → `allow(key, limit, per_seconds)` (per account, in memory).
* Cache (read-only `web` user): `from nexalink.cache import flag, quota`.
