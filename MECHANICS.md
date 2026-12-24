# Mechanics

Every number that shapes a session in the NexaLink SSRF Range: ports, subnets, the fetch policy, job limits and
timeouts, completion timers, value lengths, attacker-tool limits, accounts and resource limits. Each value names the
file it comes from; the only estimate is marked *estimated*. `mechanics.json` holds the same values in machine-readable
form, and the host tests check that the two agree and that the values match the files they name.

## How a session flows

1. **Start.** `./nexalink up` publishes NexaLink on `127.0.0.1:9080` and the dashboard on `127.0.0.1:9090`. 19
   containers run at rest.
2. **Launch a lab** in the dashboard. The validator resets it (new per-reset values: 20-character tokens, 8-character
   blind values, ports drawn from the lab's documented range) and seeds them into the one place the lab designates.
3. **Attack** through NexaLink's own features, signed in as one of the four published accounts (password
   `NexaLink!2026`; sessions last 8 hours). Each worker runs one job at a time, 15 s at most; a fetch gets 5 s to
   connect, 10 s in total and 2 MB of response, and a render 30 s.
4. **Evidence.** The validator correlates the job's connections and outputs, the internal services' events and the
   storage reads with the lab's completion rule.
5. **Solve.** The dashboard's solve timer polls every 2 s; NexaLink's solve notification receives it on its event
   stream (replaying the last 10 minutes on connect). Drift is repaired by the reconciler every 30 s.
6. **Patched build.** Switching a lab to secure keeps every number above; the destination policy refuses the request
   with one message, *"We couldn't fetch that URL."*

## Values

### Ports

| Value | Number | Source |
|---|---|---|
| app port | 9080 port | `.env.example APP_PORT` |
| dashboard port | 9090 port | `.env.example DASHBOARD_PORT` |
| default bind address | 127.0.0.1 | `docker-compose.yml ${BIND_ADDRESS:-127.0.0.1}` |
| gateway app listener | 8080 port | `services/gateway/nginx.conf` |
| gateway dashboard listener | 8090 port | `services/gateway/nginx.conf` |
| web product port | 8000 port | `services/web/nexalink/config.py PRODUCT_PORT` |
| web internal port | 9000 port | `services/web/nexalink/config.py INTERNAL_PORT` |
| worker RPC port | 7000 port | `docs/contracts.md §1` |
| validator observer port | 7101 port | `docs/contracts.md §1` |
| validator control port | 7100 port | `docs/contracts.md §1` |
| target control port | 7200 port | `docs/contracts.md §1` |
| outside control port | 7300 port | `docs/contracts.md §1` |
| hooks console port | 8001 port | `docs/contracts.md §1` |
| previews console port | 8002 port | `docs/contracts.md §1` |
| feeds console port | 8003 port | `docs/contracts.md §1` |
| imports console port | 8004 port | `docs/contracts.md §1` |
| connectors console port | 8005 port | `docs/contracts.md §1` |
| media console port | 8081 port | `docs/contracts.md §1` |
| exploit server ports | 80, 8080 | `services/outside/service/server.py` |
| metrics agent port range | 9100-9199 | `services/corpsim/service/app.py corpsim.metrics.port` |
| unlisted host reconcile port range | 8000-8999 | `PLAN.md §5.1 ledger` |
| unlisted host payroll-sync port range | 6000-6999 | `PLAN.md §5.1 ledger` |
| unlisted host treasury port range | 9000-9199 | `PLAN.md §5.1 ledger` |
| unlisted host archive port range | 10000-10999 | `PLAN.md §5.1 ledger` |
| unlisted host backoffice port range | 11000-11999 | `PLAN.md §5.1 ledger` |

### Networks

| Value | Number | Source |
|---|---|---|
| edge subnet | 172.31.90.0/24 | `.env.example EDGE_NET` |
| front subnet | 172.31.91.0/24 | `.env.example FRONT_NET` |
| appnet subnet | 172.31.92.0/24 | `.env.example APP_NET` |
| corpnet subnet | 172.31.93.0/24 | `.env.example CORP_NET` |
| control subnet | 172.31.94.0/24 | `.env.example CONTROL_NET` |
| simulated internet subnet | 203.0.113.0/24 | `.env.example INET_NET` |
| test copy subnets | 172.31.100-104.0/24, 198.51.100.0/24 | `nexalink (test branch)` |
| self-test copy subnets | 172.31.105-109.0/24, 192.0.2.0/24 | `main.py SELFTEST_NETS` |
| metadata address | 169.254.169.254 | `services/_shared/netinit.sh` |
| metadata port translated | 80 port | `services/_shared/netinit.sh` |
| containers at rest | 19 containers | `docker-compose.yml (services without a profile)` |

### Fetch policy

| Value | Number | Source |
|---|---|---|
| allowed schemes | http, https | `services/_shared/policy.json schemes` |
| allowed ports | 80, 443, 8080 | `services/_shared/policy.json ports` |
| max redirects | 3 hops | `services/_shared/policy.json max_redirects` |
| connect timeout | 5 s | `services/_shared/policy.json connect_timeout_s` |
| total timeout | 10 s | `services/_shared/policy.json total_timeout_s` |
| max response size | 2097152 bytes | `services/_shared/policy.json max_bytes` |
| max URL length | 2048 characters | `services/_shared/python/nexalink_fetch/safe.py MAX_URL` |
| vulnerable client response cap | 2097152 bytes | `services/_shared/python/nexalink_fetch/clients.py MAX_BYTES` |
| refusal message | We couldn't fetch that URL. | `docs/contracts.md §11` |

### Jobs

| Value | Number | Source |
|---|---|---|
| jobs at once per worker | 1 jobs | `services/_shared/python/nexalink_worker/runtime.py (job lock)` |
| job timeout | 15 s | `services/_shared/python/nexalink_worker/runtime.py JOB_TIMEOUT_S` |
| job timeout (Node worker) | 15000 ms | `services/_shared/node/worker.js JOB_TIMEOUT_MS` |
| render limit | 30 s | `services/export/worker/ops/_engine.py RENDER_LIMIT_S` |
| renderer fetch timeout | 8 s | `services/export/worker/ops/_engine.py URLFetcher(timeout=8)` |
| metrics agent answer delay | 2.5 s | `services/corpsim/service/app.py metrics_delay` |
| unlisted host archive answer delay | 1.0 s | `services/ledger/service/app.py ARCHIVE_DELAY` |
| internal request body cap | 4194304 bytes | `services/_shared/python/nexalink_common/httpd.py MAX_BODY` |

### Completion

| Value | Number | Source |
|---|---|---|
| solve timer | 2 s | `services/academy/academy/solve.py TIMER_SECONDS` |
| solve stream poll | 0.5 s | `services/academy/academy/solve.py STREAM_POLL_SECONDS` |
| solve stream keepalive | 15 s | `services/academy/academy/solve.py KEEPALIVE_SECONDS` |
| solve replay window | 600 s | `services/academy/academy/solve.py REPLAY_SECONDS` |
| solve streams per address | 20 connections | `services/gateway/nginx.conf limit_conn solve_streams` |
| reconciler interval | 30 s | `services/validator/validator/config.py RECONCILE_INTERVAL` |
| jobs kept | 4000 jobs | `services/validator/validator/store.py keep_jobs` |
| activity rows kept | 8000 rows | `services/validator/validator/store.py` |
| completion types | value-disclosure, target-event, credential-use, callback, blind-use | `docs/contracts.md §10` |
| labs | 77 labs | `PLAN.md §4 (docs/lab-catalog.md lists the manifests)` |
| levels | Beginner, Intermediate, Advanced, Very Hard, Insane | `docs/contracts.md §10` |
| lab test solve wait | 10 s | `tests/e2e/test_labs.py (TIMEOUT default)` |
| solution script time limit | 300 s | `tests/e2e/test_labs.py run_solution` |

### Values

| Value | Number | Source |
|---|---|---|
| token value length | 20 characters | `services/validator/validator/manifests.py ValueSpec.length` |
| blind value length | 8 characters | `services/validator/validator/manifests.py` |
| value alphabet | base32, lower case | `services/validator/validator/rules.py ALPHABET` |
| access key id length | 20 characters | `services/validator/validator/service.py (ASIA + 16)` |
| credential lifetime | 3600 s | `services/validator/validator/service.py mint` |
| metadata token TTL range | 1-21600 s | `services/imds/service/server.py put_token` |
| storage region | eu-west-2 | `services/storage/service/sigv4.py REGION` |
| storage clock skew allowed | 900 s | `services/storage/service/sigv4.py SKEW` |
| presigned URL lifetime | 900 s | `services/storage/service/app.py PRESIGN_SECONDS` |
| presigned URL max lifetime | 604800 s | `services/storage/service/sigv4.py MAX_PRESIGN` |
| scratch object max size | 1048576 bytes | `services/storage/service/app.py MAX_PUT` |
| scratch objects max | 50 objects | `services/storage/service/app.py MAX_SCRATCH` |

### Attacker tools

| Value | Number | Source |
|---|---|---|
| exploit server files max | 30 files | `services/outside/service/server.py MAX_FILES` |
| exploit file body max | 65536 bytes | `services/outside/service/server.py` |
| callback log length | 500 events | `services/outside/service/server.py CALLBACKS` |
| DNS query log length | 500 queries | `services/outside/service/server.py DNS_LOG` |
| exploit access log length | 300 requests | `services/outside/service/server.py ACCESS` |
| rebinding first answers default | 1 queries | `services/outside/service/server.py resolve` |
| rebinding answer TTL | 0 s | `services/outside/service/server.py resolve` |
| zone record TTL range | 0-86400 s | `services/outside/service/server.py` |
| zone record types | A, AAAA, CNAME | `services/outside/service/server.py` |

### Accounts

| Value | Number | Source |
|---|---|---|
| default password | NexaLink!2026 | `.env.example NEXALINK_LAB_PASSWORD` |
| published accounts | maya.chen, leo.martins, omar.haddad, priya.nair | `services/web seed accounts` |
| session lifetime | 8 h | `services/web/nexalink/config.py session_hours` |
| active API keys per user | 10 keys | `services/web/nexalink/views/settings.py` |
| GraphQL batch max | 20 operations | `services/web/nexalink/api/graphql.py MAX_BATCH` |
| SOAP timestamp skew | 300 s | `services/web/nexalink/api/soap.py MAX_SKEW_S` |
| default lab mode | vulnerable | `.env.example NEXALINK_DEFAULT_MODE` |

### Resources

| Value | Number | Source |
|---|---|---|
| gateway memory limit | 64 MB | `docker-compose.yml gateway mem_limit` |
| web memory limit | 256 MB | `docker-compose.yml web mem_limit` |
| academy memory limit | 192 MB | `docker-compose.yml academy mem_limit` |
| validator memory limit | 160 MB | `docker-compose.yml validator mem_limit` |
| worker memory limit | 160 MB | `docker-compose.yml x-worker mem_limit (previews, hooks, feeds, connectors)` |
| imports memory limit | 192 MB | `docker-compose.yml imports mem_limit` |
| media memory limit | 128 MB | `docker-compose.yml media mem_limit` |
| export memory limit | 768 MB | `docker-compose.yml export mem_limit` |
| target memory limit | 96 MB | `docker-compose.yml x-target mem_limit (admin, corpsim, partners)` |
| ledger memory limit | 48 MB | `docker-compose.yml ledger mem_limit` |
| storage memory limit | 128 MB | `docker-compose.yml storage mem_limit` |
| imds memory limit | 64 MB | `docker-compose.yml imds mem_limit` |
| cache memory limit | 64 MB | `docker-compose.yml cache mem_limit` |
| outside memory limit | 128 MB | `docker-compose.yml outside mem_limit` |
| e2e memory limit | 768 MB | `docker-compose.yml e2e mem_limit` |
| default CPU limit | 0.5 CPUs | `docker-compose.yml x-hardening cpus` |
| default process limit | 128 processes | `docker-compose.yml x-hardening pids_limit` |
| worker /tmp size | 16 MB | `docker-compose.yml x-worker tmpfs` |
| memory at rest | 0.45 GB | measured: `docker stats`, 19 containers, 2 minutes after `./nexalink up` (444–469 MiB) |

## Notes

* **Per-reset values** are drawn by the validator at each reset with `secrets` and stored until the next reset, so a
  restart does not change them. Token and blind values use lower-case base32; ports are drawn from the lab's range.
* **Port ranges** are at most 1,000 candidates each, and each lab that needs a scan has a per-account rate limit, so no
  lab is a denial-of-service exercise. The lab-specific limits (for example a bulk check of up to 50 URLs, 10 at a
  time, or three connection attempts per reset) are on each lab's page in the dashboard and in its manifest.
* **The unlisted host's address** is deliberately not listed here: finding it is part of a lab.
* **Memory at rest** was measured on 2026-12-24 after a fresh `./nexalink up`: 444–469 MiB across the 19 containers
  (the plan estimated 0.85 GB; the limit is 1.5 GB). A Chromium render in the export worker peaks at about 340 MiB.
