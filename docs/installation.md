# Installation

> **Intentionally vulnerable.** NexaLink contains deliberate server-side request forgery vulnerabilities. It runs on
> `127.0.0.1` by default; keep it there unless you are on a trusted, isolated lab network.

## Requirements

| Need | Why |
|---|---|
| Docker Engine **28 or newer** | The internal networks use the isolated gateway mode, which needs Engine 28. The launcher checks the version |
| Docker Compose plugin **2.20 or newer** | `docker compose` with profiles and `--wait` |
| About **2.5 GB** of disk | Images (Python, Node, PHP, Redis, nginx and the Chromium/WeasyPrint export image share layers) |
| About **0.5 GB** of memory at rest | 19 containers (measured about 450 MB); a PDF or screenshot job adds up to about 0.35 GB while it runs |
| Ports **9080** and **9090** free | NexaLink and the dashboard |
| Subnets `172.31.90–94.0/24` and `203.0.113.0/24` free | The range's internal networks (changeable in `.env`) |
| `bash`, `curl`, `python3` 3.11+ | The launcher, the tests and `main.py` |
| Internet access while building | Package downloads during `docker compose build` only. Nothing in the range has internet access at run time |

## First start

```bash
./nexalink up
```

1. The launcher checks Docker, creates `.env` from `.env.example` the first time (every `change-me` secret becomes a
   random value; `.env` is never changed afterwards), refuses to start if a subnet or port is taken, builds the
   images and starts the range.
2. It waits until both front doors answer, then prints:

```
  NexaLink (business application):     http://127.0.0.1:9080
  SSRF Range (training dashboard):     http://127.0.0.1:9090
  Accounts: maya.chen, leo.martins, omar.haddad (Larkspur Logistics), priya.nair (Bluefin Analytics)
            password: NexaLink!2026
```

3. Open the dashboard, pick a lab and press **Launch lab**. The lab page tells you which account and which NexaLink
   page to start from.

`python3 main.py` does the same and opens the dashboard in your browser.

## Settings in `.env`

| Variable | Default | Meaning |
|---|---|---|
| `BIND_ADDRESS` | `127.0.0.1` | The address the two ports are published on. Leave it; use `./nexalink up <address>` for another address, for one run |
| `APP_PORT`, `DASHBOARD_PORT` | `9080`, `9090` | Host ports of NexaLink and the dashboard |
| `NEXALINK_LAB_PASSWORD` | `NexaLink!2026` | Password of the four published accounts (run `./nexalink up` again after changing it) |
| `NEXALINK_DEFAULT_MODE` | `vulnerable` | `secure` starts every lab in the patched build |
| `EDGE_NET`, `FRONT_NET`, `APP_NET`, `CORP_NET`, `CONTROL_NET`, `INET_NET` | `172.31.90` … `172.31.94`, `203.0.113` | The first three parts of each /24 subnet |
| Everything else | random | Internal keys and tokens between the services. Never needed by you, never inside a fetch worker |

## Reaching the range from another machine

Only on a **trusted, isolated lab network**:

```bash
./nexalink up 192.168.1.7      # one of this machine's own IPv4 addresses
```

* The address must be on one of this machine's interfaces (`ip -4 -o addr show`). `0.0.0.0`, host names and
  addresses of other machines are refused before anything is built or started.
* NexaLink is then on `http://192.168.1.7:9080` and the dashboard on `http://192.168.1.7:9090`, and nothing is on
  `127.0.0.1`. Links between them, sign-in, cookies and the solve notification work from the other machine.
* The launcher prints a warning: the intentionally vulnerable range is now reachable by every machine that can reach
  that address.
* The address is for this run only. It is never written to `.env`. `./nexalink status` shows the address in use, and
  `./nexalink up` (no address) puts the range back on `127.0.0.1`.
* The fetch workers still cannot reach that address, your LAN or the internet. To check it on your own network:
  `NEXALINK_TEST_LAN_ADDRESS=192.168.1.7 ./nexalink test`.

## Everyday commands

| Command | What it does |
|---|---|
| `./nexalink status` | Container status and the addresses in use |
| `./nexalink logs [service]` | Follow logs (`web`, `academy`, `validator`, a worker, a target) |
| `./nexalink reset <lab-id>` | New values for one lab and its objects restored |
| `./nexalink reset all` | Every lab, plus all NexaLink data restored and every NexaLink session signed out |
| `./nexalink mode <lab-id\|all> secure` | The patched build for one lab, or all; `vulnerable` switches back |
| `./nexalink stop` | Stop everything, keep containers and data |
| `./nexalink down` | Remove containers, networks, volumes (progress included) and the range's images |
| `./nexalink test` | Every test suite in a throwaway copy (see the README) |

## Updating and removing

* After pulling a new version: `./nexalink up` rebuilds what changed and keeps your progress and NexaLink data.
* `./nexalink down` removes everything the range created, including its images and volumes. Your `.env` stays; delete
  it by hand for completely fresh secrets.

## Checking the range from a script

```bash
python3 main.py --screenshot shots/labs.png     # a picture of the dashboard's Labs page
python3 main.py --self-test shots/self-test.json
```

Both start a separate throwaway copy (`nexalink-ssrf-selftest`, subnets `172.31.105–109` and `192.0.2.0/24`, random
ports on `127.0.0.1`), so a running range is never touched, and remove it afterwards. The self-test signs in as
`maya.chen`, moves through NexaLink's pages, solves BAS-01 and CLD-01 and checks that the dashboard shows the solves
and its status pills. Its file reads `{"version": 1, "steps": [{"step": "move", ...}, {"step": "act", ...},
{"step": "hud", ...}]}`.
