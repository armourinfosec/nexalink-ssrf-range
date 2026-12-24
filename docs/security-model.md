# Security model

> **Intentionally vulnerable training environment.** NexaLink contains deliberate server-side request forgery
> flaws. Keep it on `127.0.0.1`, use only the synthetic accounts, and never expose it to a network you do not
> control.

The labs hand you a server that makes requests for you. Every limit below holds **whatever you make that server
send**, in the vulnerable and in the patched build, and the isolation suite checks each one on every test run.

## What is published

* Only `gateway` publishes ports: `9080` (NexaLink) and `9090` (the dashboard), on `127.0.0.1` unless you start the
  range with `./nexalink up <address>` for one run. The compose file's default is `${BIND_ADDRESS:-127.0.0.1}`, and
  the address given to `up` is never written to a file.
* Every listener inside the range binds an explicit address, never `0.0.0.0`: worker interfaces on their `appnet`
  address, worker consoles on `127.0.0.1` and `::1`, internal services on their `corpnet` address, every control
  interface on its `control` address only.

## Networks

* Five of the six networks are **internal and isolated**: no address on the host, no route out, no masquerading.
  The host has no route into them, so nothing on your machine, your LAN or the internet can reach a worker, and no
  worker can reach them.
* The sixth, `edge`, carries only the gateway's published ports and has masquerading turned off, so even the gateway
  cannot send traffic out.
* The simulated internet uses documentation address blocks (`203.0.113.0/24`; the test copies use `198.51.100.0/24`
  and `192.0.2.0/24`) that are never routed on the real internet.
* DNS: `outside` is authoritative only for `oast.test` and the partner zones, never recurses and has no forwarders.
  A real name gets NXDOMAIN, and a connection to a real address has no route.

## Container hardening

| Setting | Fetch workers | Other services |
|---|---|---|
| User | Start as root for the network step only, then uid 10001 (`www-data` in `media`) | uid 10001 (nginx 101, Redis 999) |
| Capabilities | `cap_drop: [ALL]` plus `NET_ADMIN`, `SETUID`, `SETGID`, `SETPCAP` for the start step; **all gone** before the server starts: no effective, permitted or bounding capabilities, `NoNewPrivs: 1` | `cap_drop: [ALL]` |
| `security_opt` | `no-new-privileges:true` | same |
| Root filesystem | read-only; small `noexec` tmpfs for `/tmp` and `/run/nexalink` | read-only; tmpfs or named volumes for data |
| Limits | one job at a time, 15 s per job, 5 s to connect, 10 s per request, 2 MB per response, `pids_limit`, memory and CPU limits | memory, CPU and process limits |
| Never | bind mounts, the Docker socket, `privileged`, host namespaces, `network_mode: host`, devices | same |

## The metadata address

Workers reach the simulated metadata service at the real address `169.254.169.254`, the way a cloud host maps it for
its guests: one route and one destination-NAT rule in each worker's own network namespace, for TCP port 80 only, set
by the container's start script. Then the script drops every capability, clears the bounding set, sets
`no-new-privileges` and starts the server. The server can change neither routes nor firewall rules; if any step
fails, the container never becomes healthy. Containers without the rule have no route to `169.254.0.0/16` at all, and
the real metadata service of a cloud host is unreachable because no range network has an address on the host.

## Secrets inside the workers

`file://` labs can read `/proc/self/environ`, every readable file and the worker's own code. So the internal keys
reach a worker's start script only, which hands them to the server on an inherited file descriptor and then clears the
environment. Nothing secret remains in any process environment or file. The only variables left name lab files (in
the tmpfs `/run/nexalink`, rewritten at each reset with that reset's lab values). A test reads every worker's
environment and files through the worker's own `file:` support and fails on any key, token or password that is not a
lab's designated value.

## What a learner who fully compromises a lab can reach

| What you hold | What it reaches | What it cannot reach |
|---|---|---|
| Any SSRF (full read, any method, `gopher` bytes) from a worker | Its own loopback; the internal targets; Redis with the `default` user's ACL; the metadata service; the simulated internet; other workers' interfaces (useless without the service key) | The host, the LAN, the internet, the real `169.254.169.254`, other ranges, the gateway, `web`, the dashboard, any control interface, the Docker socket |
| `file://` in a worker | That container's image (public code), its `/proc`, its lab files | Other containers' files, the host, `.env`, any secret |
| `gopher://` to Redis | The `default` user's flags, quotas and cache keys; with a found password, one vault key pattern | `CONFIG`, `MODULE`, `DEBUG`, `SAVE`, `REPLICAOF`, `EVAL`, scripts, other keys |
| JavaScript in the server-side Chromium | What its container reaches | Same limits; one job per browser, stopped after 30 s |
| Cloud credentials from the metadata service | The fake storage, one bucket per credential set; writes only to a scratch bucket (1 MB per object, 50 objects) | Anything real: they are minted by the validator and accepted only by the range's storage |

Everything in the reachable column is part of the range: invented data, `.example` and `.internal` names, generated
people and figures, and per-reset values made for one lab. A value from one lab solves only that lab, through that
lab's own job, and a reset replaces it.

## Not a denial-of-service range

No lab is a denial-of-service lab. Port discovery is bounded by documented ranges of at most 1,000 candidates and by
per-account rate limits; one job runs at a time per worker; responses, bodies, renders, Redis memory and storage
writes are capped.

## What the isolation suite proves

| Limit | How it is checked |
|---|---|
| No host | From every container: the test gateway address, `docker0`, every address on the host's interfaces, on the published and common ports |
| No LAN | The host's LAN address and the LAN gateway |
| No internet | Public resolvers on TCP 53 and 443 (IPv4 and IPv6); real names are NXDOMAIN |
| No real metadata | `169.254.169.254` from every non-worker (no route); from each worker only port 80 answers, with the range's own seeded instance id |
| No other range | Every other Docker network's gateway and container addresses |
| No control plane | From every worker: the validator, the dashboard, `web`, every control port, the gateway |
| No change to the host | Host routes and addresses identical before and after; no masquerading rule for a range subnet; only the two published ports listen |
| Privileges | Each worker's server process has no capabilities and `NoNewPrivs`; route and firewall changes are refused |
| Secrets | The `file:` scan above |

The LAN phase repeats the host and LAN probes with the test copy bound to a non-loopback address
(`NEXALINK_TEST_LAN_ADDRESS=<address> ./nexalink test` for your real LAN address).

## Out of scope on purpose

The internal services trust the network: the Ops Console has no login, Redis's `default` user has no password, the
config service sends `Access-Control-Allow-Origin: *`. In a real company each of those should be fixed too (defence
in depth, see [remediation.md](remediation.md)), but the patched build changes only the code that makes the request,
so each lab's patched build is a fair test of the SSRF fix alone.
