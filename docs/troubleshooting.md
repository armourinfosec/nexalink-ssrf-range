# Troubleshooting

## Starting

| Message or symptom | Cause and fix |
|---|---|
| `Docker is required` | Install Docker Engine 28 or newer with the Compose plugin |
| `Docker Engine 28 or newer is required (isolated internal network gateway)` | Update Docker. The range's internal networks have no address on the host, which needs Engine 28 |
| `The Docker Compose plugin is required` | Install the `docker-compose-plugin` package (Compose 2.20 or newer) |
| `Subnet already in use: 172.31.9x.0/24 (…)` | Another Docker network (often another range) or a host route (often a VPN) uses that subnet. Pick free values for `EDGE_NET`, `FRONT_NET`, `APP_NET`, `CORP_NET`, `CONTROL_NET` or `INET_NET` in `.env` (the first three parts of a /24) |
| `Port 9080 is already in use on this machine` | Stop what uses it (`ss -ltnp 'sport = :9080'`) or set `APP_PORT` / `DASHBOARD_PORT` in `.env` |
| `Refusing 0.0.0.0` / `Not an IPv4 address` / `… is not an address of this machine` | `./nexalink up <address>` takes one IPv4 address of this machine (`ip -4 -o addr show`), never a host name or `0.0.0.0` |
| `Services did not become ready` | `./nexalink status` shows which container is not healthy; `./nexalink logs <service>` shows why. A worker that cannot set its metadata route exits on purpose (fail closed): check that Docker allows `NET_ADMIN` for containers |
| The build fails while downloading packages | Building needs internet access (Python, npm and Debian packages). Running does not |

## In the dashboard

| Symptom | Cause and fix |
|---|---|
| The pill says *NexaLink: unreachable* | The validator cannot reach NexaLink: `./nexalink status`, then `./nexalink logs web` |
| *Callbacks unavailable* / *Exploit server unavailable* | The `outside` service is down: `./nexalink logs outside` |
| A lab shows *Starting* | A service restarted and lost its seeded state; the validator re-seeds it within 30 s. `./nexalink reset <lab-id>` forces it |
| A lab does not solve | Check that the lab runs the **vulnerable** build (the lab page says so), that you did not reset it in between (values change at each reset), and that the value came back from NexaLink rather than from something you typed or put on the exploit server (an echoed value does not count). The lab's *Recent activity* shows each job NexaLink ran and what its engine connected to |
| Activity shows *blocked* | That lab is on the patched build. *Launch lab* switches it back |
| The solve notification does not appear in NexaLink | Its *On \| Off* switch may be off; or the browser blocks the event stream (try another browser). The dashboard shows the solve either way |

## In NexaLink

| Symptom | Cause and fix |
|---|---|
| "We couldn't fetch that URL." | The patched build refused the request, or the destination did not answer. Both look the same on purpose |
| Signed out unexpectedly | A lab that changes an account signs that account out at reset, and `./nexalink reset all` signs everybody out. Sign in again |
| "Too many requests" | Some features are rate limited per account (bulk checks, connection attempts). Wait a minute |
| A name does not resolve | Only range names exist: `*.nexalink.internal`, `*.oast.test`, the partner names under `.example`. Real names get NXDOMAIN by design |

## Tests

| Symptom | Cause and fix |
|---|---|
| `Subnet already in use` during `./nexalink test` | The test copy uses `172.31.100–104` and `198.51.100.0/24`. A previous run may still exist: `docker compose -p nexalink-ssrf-test --profile "*" down --volumes --remove-orphans` |
| `main.py --self-test` refuses to start | Its copy uses `172.31.105–109` and `192.0.2.0/24`; remove a leftover with `docker compose -p nexalink-ssrf-selftest --profile "*" down --volumes --remove-orphans` |
| A suite reports a failure because it could not run | By design: a suite that cannot run is a failure, never a skip. Its output above the summary says why |

## Starting again from scratch

```bash
./nexalink down     # removes containers, networks, volumes (progress included) and the range's images
./nexalink up
```

Delete `.env` before `up` if you also want new internal secrets.
