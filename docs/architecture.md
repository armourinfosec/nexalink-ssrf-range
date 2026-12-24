# Architecture

NexaLink SSRF Range is a Docker Compose project of 19 containers at rest (20 while the tests run). This page explains
what each one plays, how they are connected, and how a lab's vulnerable and patched builds live side by side.

## The two front doors

| Address | Behind it |
|---|---|
| `http://127.0.0.1:9080` | **NexaLink**, the product under test (`gateway` → `web`), plus `/storage/` (the S3-compatible object storage, for credentials you obtained) and `/__solve/` (the solve notification) |
| `http://127.0.0.1:9090` | **SSRF Range**, the training dashboard (`gateway` → `academy`) |

Only the `gateway` container publishes ports, and only on the address `./nexalink up` was given (`127.0.0.1` by
default). Everything else sits on internal networks the host cannot reach and that cannot reach the host.

## Services

### Front and training side

| Service | Stack | Role |
|---|---|---|
| `gateway` | nginx 1.27 | The only entry point: `:8080` for NexaLink, `:8090` for the dashboard. Denies `/internal/`, caps bodies at 2 MB, adds the solve notification script to NexaLink's pages |
| `web` | Python 3.12, Flask 3.1, gunicorn | **NexaLink** itself: pages, sessions, CSRF, roles, the REST API (`/api/v1`, `/api/v2`), SOAP services (`/soap/<Service>`) and GraphQL (`/graphql`, `/graphql/beta`). It **never opens an outbound connection**: every fetch is a call to the worker that owns the feature |
| `academy` | Python 3.12, Flask 3.1, SQLite | The training dashboard: catalogue, lab pages, hints, walkthroughs, source view, progress, and your tools (Callbacks, Exploit server, DNS) |
| `validator` | Python 3.12, SQLite, Redis client | The one authority on lab state: per-reset values, modes, observations, target events, completion rules, resets, the reconciler and the ledger of minted cloud credentials |

### Fetch workers: the SSRF surface

Each worker plays one NexaLink micro-service and one cloud instance. Every lab's vulnerable and secure code sits in
the worker that owns its feature, and the engine named here is what really sends the request.

| Worker | Engine | NexaLink features |
|---|---|---|
| `previews` | Python requests 2.34 / urllib3 2.8 | Link previews, Spaces unfurls, short-link referrer insights |
| `hooks` | Python requests 2.34 | Webhooks (test, deliveries, verification, replay), automation HTTP actions, chat-channel notifications |
| `imports` | pycurl 7.49 → libcurl 8.14 (every protocol compiled in), Python `urllib.request` | URL imports (CSV, JSON, calendar), data sync sources |
| `feeds` | feedparser 6.0 (parsing only) + requests (fetching) | Feeds, feed discovery, enclosures, OPML, publisher subscriptions |
| `connectors` | Node 24: `http.get` with legacy `url.parse`, built-in `fetch` (undici), `dns.lookup` | Connectors (test connection, schema import, OAuth discovery), uptime and keyword monitors, status pages, webmentions |
| `media` | PHP 8.4: ext-curl → libcurl 8.14, `file_get_contents` (streams), `parse_url`, `filter_var` | Avatars and logos by URL, image proxy, digest e-mails |
| `export` | WeasyPrint 70, Chromium driven by Playwright | PDF exports, page screenshots, SVG logo rendering, HTML reports |

Each worker also has its own **loopback-only console** (on `127.0.0.1` and `::1` inside that container), as many
real micro-services do: a status page, a debug view, the service's own configuration. Several labs are about reaching
one.

### The company's internal network

| Service | Name on the internal network | What it plays |
|---|---|---|
| `admin` | `admin.nexalink.internal` | The NexaLink **Ops Console**: workspaces and plans, accounts and roles, support tokens, maintenance, audit. It trusts every request from the internal network (no login): the realistic mistake the labs exploit |
| `corpsim` | `config.`, `wiki.`, `ci.`, `metrics.nexalink.internal` | An internal config service (CORS `*` under `/cloud/`), a wiki with runbooks, a CI server that can send its own test hook, and a slow metrics agent on a per-reset port |
| `ledger` | none | A host that is not in the internal directory, serving five internal apps on per-reset ports. Finding it is part of a lab |
| `imds` | `169.254.169.254` (inside each worker) | Simulated cloud **instance metadata**, AWS-compatible ([cloud-metadata.md](cloud-metadata.md)) |
| `storage` | `storage.nexalink.internal` | Simulated **S3-compatible object storage** with SigV4, also published at `http://127.0.0.1:9080/storage/` |
| `cache` | `cache.nexalink.internal:6379` | Redis 8.2: feature flags, quotas and vault keys, with ACL users (the `default` user has no password) |

### The simulated internet

| Service | Names | Role |
|---|---|---|
| `outside` | `exploit.oast.test`, `*.cb.oast.test`, `*.ip.oast.test`, `*.rebind.oast.test`, `*.zone.oast.test` | **Your** exploit server, callback listener and authoritative DNS ([attacker-tools.md](attacker-tools.md)) |
| `partners` | `www.northwind-news.example`, `cdn.brightpixel.example`, `files.partnerdrive.example`, `hooks.acmecrm.example`, `id.partner-sso.example`, `video.vidcast.example`, `status.statusbeam.example`, `harbor-weekly.example` | Third-party sites NexaLink integrates with: articles with Open Graph tags, feeds, files, a webhook receiver, OAuth metadata, oEmbed, a status page |

Every name uses a reserved top-level domain (`.test`, `.example`, `.internal`), so none of them can exist on the
internet.

## Networks

```
             127.0.0.1:9080            127.0.0.1:9090
                   │                         │
  ┌── edge (bridge; publishing only; no masquerade) ─────────────────┐
  │                             gateway                              │
  └────────────────────────────────┬─────────────────────────────────┘
  ┌── front (internal, isolated) ──┴─────────────────────────────────┐
  │  gateway   web   academy   storage (public S3)   (e2e in tests)  │
  └──────────────┬───────────────────────────────────────────────────┘
  ┌── appnet (internal, isolated) ───────────────────────────────────┐
  │  web → worker calls · workers → validator observations · cache    │
  │  web  validator  cache  previews hooks imports feeds connectors   │
  │  media export                                                     │
  └──────────────────────────────────────────────────────────────────┘
  ┌── corpnet (internal, isolated): "the company LAN" ───────────────┐
  │  admin  corpsim  ledger  imds  storage  cache                     │
  │  previews hooks imports feeds connectors media export             │
  └──────────────────────────────────────────────────────────────────┘
  ┌── inet (internal, isolated): "the internet" ─────────────────────┐
  │  outside   partners   corpsim (outgoing only)                     │
  │  previews hooks imports feeds connectors media export             │
  └──────────────────────────────────────────────────────────────────┘
  ┌── control (internal, isolated) ──────────────────────────────────┐
  │  academy  validator  web  admin corpsim ledger imds storage       │
  │  outside   (no worker is on this network)                         │
  └──────────────────────────────────────────────────────────────────┘
```

| Network | Range | Test copy | Self-test copy |
|---|---|---|---|
| `edge` | `172.31.90.0/24` | `172.31.100.0/24` | `172.31.105.0/24` |
| `front` | `172.31.91.0/24` | `172.31.101.0/24` | `172.31.106.0/24` |
| `appnet` | `172.31.92.0/24` | `172.31.102.0/24` | `172.31.107.0/24` |
| `corpnet` | `172.31.93.0/24` | `172.31.103.0/24` | `172.31.108.0/24` |
| `control` | `172.31.94.0/24` | `172.31.104.0/24` | `172.31.109.0/24` |
| `inet` | `203.0.113.0/24` (TEST-NET-3) | `198.51.100.0/24` (TEST-NET-2) | `192.0.2.0/24` (TEST-NET-1) |

* Every network except `edge` is **internal and isolated** (Docker Engine 28's `gateway_mode_ipv4: isolated`): it has
  no address on the host, so the host has no route into it and its containers have no default route out. `edge` is a
  normal bridge with masquerading turned off, and only the gateway is on it.
* The simulated internet uses documentation address blocks that are never routed on the real internet.
* **Workers** are on `appnet`, `corpnet` and `inet` only, never on `edge`, `front` or `control`, so they cannot reach
  the gateway, the dashboard, the validator's control interface or any target's control port.
* Workers resolve names through Docker's embedded resolver, which answers the internal names and forwards everything
  else to `outside`. `outside` answers only its own zones and returns NXDOMAIN for every real name.
* The launcher refuses to start when one of the subnets is already used by another Docker network or a host route,
  and every subnet can be changed in `.env`.

## How a fetch becomes evidence

1. You use a NexaLink feature (for example *Send test* on a webhook). `web` checks your session and role and calls
   the owning worker: `POST /v1/ops/webhooks.test`. `web` never knows which lab an operation belongs to, so no lab
   wording can leak into a page.
2. The worker runs the operation **one job at a time** (15 s at most) and reports to the validator: the job's start
   and inputs, each connection the engine made (the host as the client parsed it, the addresses it resolved and
   connected to, redirects, status), what the feature returned, and the job's end.
3. Internal services report their own events (a plan changed, a role changed, an object read with an access key, a
   callback received), each with the source address of the request.
4. Because jobs are serialised per worker, an event from a worker's address maps to exactly one open job and its lab:
   no marker in your request is needed. The validator applies the lab's completion rule and records the evidence line
   the dashboard shows.

## Both builds, side by side

* Every lab operation has a vulnerable and a secure implementation, both always loaded in the same image. The worker
  picks one per request from the lab's current mode. Source regions are marked so the dashboard can show them side by
  side.
* Eight API labs keep part of their flaw in `web`'s API layer (a SOAP filter, a GraphQL scalar, a method override, a
  content-type branch, a hidden WSDL operation); those handlers follow the lab's mode too. The fix itself still lives
  where the connection is made, in the worker's destination policy ([remediation.md](remediation.md)).
* Modes are set per lab at runtime from the lab page, with `./nexalink mode <lab-id|all> <vulnerable|secure>`, or for
  every lab with `NEXALINK_DEFAULT_MODE=secure` in `.env`. NexaLink is identical in both modes.

## Resets and the reconciler

A reset draws the lab's new values and seeds them, through control interfaces the workers cannot reach, into the one
place the lab designates: a worker console, an instance's user data or tags, an internal page, a Redis key, a storage
object, a port. Every 30 s the validator compares every worker's and target's mode and seeded state with its database
and repairs drift; until then the lab shows *Starting* and cannot be solved.

## Repository layout

```text
app/
├── nexalink              launcher: up [address] | stop | down | status | logs | reset | mode | test
├── main.py               python3 main.py | --screenshot out.png | --self-test out.json
├── docker-compose.yml  .env.example  MECHANICS.md  mechanics.json
├── labs/<lab-id>/        lab-manifest.yaml, walkthrough.md, solution.py (Very Hard and Insane), fixtures
├── services/             gateway, web, academy, validator, the seven workers, the targets, outside, partners,
│                         and _shared (the destination policy and the safe fetch libraries for Python, Node and PHP)
├── tests/                host (stdlib unittest), e2e (from the learner's position), suites.sh
├── tools/                seed generator, catalogue generator, isolation verifier, test summary
└── docs/                 these pages
```
