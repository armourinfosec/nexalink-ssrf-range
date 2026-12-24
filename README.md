<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/brand/armour-infosec-on-dark-1200.png">
    <img src=".github/brand/armour-infosec-on-light-1200.png" alt="Armour Infosec" width="360">
  </picture>
</p>

<p align="center">
  <img src=".github/banner.png" alt="NexaLink SSRF Range — 77 hands-on server-side request forgery labs in a realistic link and integration platform, from loopback and cloud metadata to DNS rebinding, gopher and server-side browsers" width="100%">
</p>

# NexaLink SSRF Range

> ⚠️ **Intentionally vulnerable security training environment.** NexaLink contains deliberate server-side request
> forgery vulnerabilities (CWE-918 and related). Run it only on your own machine. It runs on `127.0.0.1` by default
> and must never be exposed on a shared or public network. Use only the synthetic accounts below.
>
> To reach it from another machine on a **trusted, isolated lab network**, start it on one of this machine's own
> addresses for that run only, for example `./nexalink up 192.168.1.7`. Every machine that can reach that address
> can then exploit the range. `./nexalink up` (no address) puts it back on `127.0.0.1`.

This range teaches you to find, exploit, understand and fix **server-side request forgery (SSRF)** in the normal
workflows of a realistic integration and link platform: webhooks, link previews, URL imports, feeds, connectors,
monitors, avatars, PDF exports and screenshots. You make NexaLink's own servers send requests for you: to their
loopback consoles, to the company's internal network, to the simulated cloud instance metadata service and object
storage, and through Redis with `gopher://`, past filters, redirects, DNS rebinding and server-side browsers. Then
you meet the same classes through NexaLink's **REST, SOAP and GraphQL** APIs, up to Very Hard and Insane labs that
need a script or a chain of steps. Every request is sent by a real engine: Python **requests**, **urllib** and
**pycurl/libcurl**, Node 24 **`http`** and **`fetch`**, PHP 8.4 **ext-curl** and **streams**, **WeasyPrint** and
**Chromium**.

| Interface | URL | Purpose |
|---|---|---|
| **SSRF Range** (NexaLink Security Academy) | http://127.0.0.1:9090 | Training dashboard: lab catalogue, objectives, hints, walkthroughs, vulnerable and secure source side by side, launch, patched-build switch, reset, progress, and your attacker tools: **Callbacks**, **Exploit server** and **DNS** |
| **NexaLink** | http://127.0.0.1:9080 | The product under test: NexaLink, the link and integration platform of the fictional NexaLink Ltd (links, spaces, webhooks, connectors, data imports, feeds, monitors, exports, the developer API) |

NexaLink looks and behaves like a real product and contains no training wording or hints. Everything about the
labs lives in the dashboard. Its only training element is the small solve notification the range adds to its pages.

## What is inside

* **77 labs** on five levels (Beginner, Intermediate, Advanced, Very Hard, Insane): 28 of the range's own in ten
  categories, 25 API labs and 24 Very Hard and Insane API labs, each with a manifest, hints, a walkthrough, the
  vulnerable and the secure code, and an automated exploit that the tests run against both builds.
* **NexaLink** (Flask), which never opens an outbound connection itself: every fetch is done by one of seven
  **fetch workers** (`previews`, `hooks`, `imports`, `feeds`, `connectors`, `media`, `export`), each playing one
  NexaLink micro-service and one cloud instance.
* **The company's internal network**: the NexaLink Ops Console, an internal config service, a wiki, a CI server, a
  slow metrics agent, an unlisted host with five internal apps, a Redis cache, AWS-compatible **instance metadata**
  on `169.254.169.254` (inside the workers only) and S3-compatible **object storage**.
* **A simulated internet** on a documentation address block: partner sites (news, CDN, files, a CRM webhook receiver,
  an OAuth provider, oEmbed, a status page, a feed) and **your own** exploit server, callback listener and DNS zone.
* **A patched build of every lab**, switchable at runtime: the same request on the same URL, refused where the
  connection is made.
* **Docs** in [`docs/`](docs/), also readable in the dashboard under *Docs*.

## Requirements

* Docker Engine **28 or newer** (the range uses isolated internal networks, which need it) with the Compose plugin
  **2.20 or newer**. The launcher checks both.
* About **2.5 GB** of disk for the images and about **0.5 GB of memory** at rest (all 19 containers; a PDF or
  screenshot job adds up to about 0.35 GB while it runs).
* Ports **9080** and **9090** free on `127.0.0.1`, internet access while the images build, and nothing else: no lab
  needs the internet, a DNS change on your machine or a hosts-file entry.
* The subnets `172.31.90.0/24` to `172.31.94.0/24` and `203.0.113.0/24` free (change them in `.env` if a VPN or
  another range uses them; the launcher refuses to start on a clash). Tests use `172.31.100–104` and
  `198.51.100.0/24`, the self-test `172.31.105–109` and `192.0.2.0/24`.
* Linux or macOS with `bash`, `curl` and `python3` (3.11 or newer) for the launcher, the tests and `main.py`.

## Quick start

```bash
./nexalink up
# NexaLink:   http://127.0.0.1:9080
# Dashboard:  http://127.0.0.1:9090   pick a lab and press "Launch lab"
```

The first `up` creates `.env` with random internal secrets and builds the images (a few minutes). `python3 main.py`
does the same and opens the dashboard in your browser.

| Account | Role | Workspace |
|---|---|---|
| `maya.chen` | Owner | Larkspur Logistics (your default account) |
| `leo.martins` | Admin | Larkspur Logistics |
| `omar.haddad` | Member | Larkspur Logistics |
| `priya.nair` | Owner | Bluefin Analytics |

All four use the password `NexaLink!2026`, which you can change with `NEXALINK_LAB_PASSWORD` in `.env` (then run
`./nexalink up` again). The lab page says which account a lab starts from.

**On another machine of a trusted lab network.** `./nexalink up 192.168.1.7` (one of this machine's own IPv4
addresses) serves NexaLink on `http://192.168.1.7:9080` and the dashboard on `http://192.168.1.7:9090`, and nothing
on `127.0.0.1`. The launcher refuses `0.0.0.0`, host names and addresses that are not on this machine, and prints the
same warning as above: the intentionally vulnerable range is then reachable by every machine that can reach that
address. The address is for that run only and is never written to `.env`; `./nexalink up` returns it to
`127.0.0.1`. Even then no fetch worker can reach that address, your LAN or the internet: the isolation tests check
it.

## Launcher commands

| Command | What it does |
|---|---|
| `./nexalink up [address]` | Build the images and start the range on `127.0.0.1`, or on one of this machine's IPv4 addresses for a trusted lab network (this run only) |
| `./nexalink stop` | Stop the containers but keep them and their data (progress, NexaLink data) |
| `./nexalink down` | Stop and **remove** the containers, networks, volumes and range images |
| `./nexalink status` | Show container status and the addresses in use |
| `./nexalink logs [service]` | Follow the logs of every service, or of one |
| `./nexalink reset [lab-id\|all]` | Restore one lab (new per-reset values, its objects restored), or every lab and all NexaLink data |
| `./nexalink mode <lab-id\|all> <vulnerable\|secure>` | Switch one lab, or all, between the vulnerable and the patched build |
| `./nexalink test` | Run every test suite in a separate, throwaway copy of the range (your range and progress are not touched) |

`python3 main.py` runs `./nexalink up` and opens the dashboard. `python3 main.py --screenshot <file.png>` and
`python3 main.py --self-test <file.json>` start a separate throwaway copy (`nexalink-ssrf-selftest`), save a picture
of the dashboard's Labs page or the result of a short scripted session (sign in, move through NexaLink, solve BAS-01
and CLD-01, check that the dashboard shows the solves), and remove the copy again.

## Labs

<!-- catalogue:start -->

**77 labs** on five levels. The full table, with each lab's engine, feature and completion rule, is in [docs/lab-catalog.md](docs/lab-catalog.md).

| Group | Category | Labs | Codes | Levels |
|---|---|---|---|---|
| The range's own labs | Basic SSRF | 3 | BAS-01, BAS-02, BAS-03 | 2 Beginner, 1 Intermediate |
| The range's own labs | Cloud metadata | 3 | CLD-01, CLD-02, CLD-03 | 1 Beginner, 1 Intermediate, 1 Advanced |
| The range's own labs | Filter bypass | 7 | FLT-01, FLT-02, FLT-03, FLT-04, FLT-05, FLT-06, FLT-07 | 1 Beginner, 4 Intermediate, 2 Advanced |
| The range's own labs | Redirects | 2 | RED-01, RED-02 | 1 Intermediate, 1 Advanced |
| The range's own labs | DNS rebinding | 1 | RBD-01 | 1 Advanced |
| The range's own labs | URL schemes | 3 | SCH-01, SCH-02, SCH-03 | 1 Intermediate, 2 Advanced |
| The range's own labs | Blind SSRF | 2 | BLD-01, BLD-02 | 1 Intermediate, 1 Advanced |
| The range's own labs | Documents and renderers | 4 | DOC-01, DOC-02, DOC-03, DOC-04 | 3 Intermediate, 1 Advanced |
| The range's own labs | Second-order | 2 | SO-01, SO-02 | 1 Intermediate, 1 Advanced |
| The range's own labs | Request headers | 1 | HDR-01 | 1 Beginner |
| API labs | REST API | 9 | REST-01, REST-02, REST-03, REST-04, REST-05, REST-06, REST-07, REST-08, REST-09 | 3 Beginner, 3 Intermediate, 3 Advanced |
| API labs | SOAP API | 8 | SOAP-01, SOAP-02, SOAP-03, SOAP-04, SOAP-05, SOAP-06, SOAP-07, SOAP-08 | 3 Beginner, 3 Intermediate, 2 Advanced |
| API labs | GraphQL API | 8 | GQL-01, GQL-02, GQL-03, GQL-04, GQL-05, GQL-06, GQL-07, GQL-08 | 2 Beginner, 3 Intermediate, 3 Advanced |
| Very Hard and Insane API labs | REST API | 8 | REST-VH-01, REST-VH-02, REST-VH-03, REST-VH-04, REST-INS-01, REST-INS-02, REST-INS-03, REST-INS-04 | 4 Very Hard, 4 Insane |
| Very Hard and Insane API labs | SOAP API | 8 | SOAP-VH-01, SOAP-VH-02, SOAP-VH-03, SOAP-VH-04, SOAP-INS-01, SOAP-INS-02, SOAP-INS-03, SOAP-INS-04 | 4 Very Hard, 4 Insane |
| Very Hard and Insane API labs | GraphQL API | 8 | GQL-VH-01, GQL-VH-02, GQL-VH-03, GQL-VH-04, GQL-INS-01, GQL-INS-02, GQL-INS-03, GQL-INS-04 | 4 Very Hard, 4 Insane |

By level: Beginner 13, Intermediate 22, Advanced 18, Very Hard 12, Insane 12; 77 in total.

<!-- catalogue:end -->

Every lab's page in the dashboard has its objective, the account to use, hints you open one at a time, a
walkthrough, the vulnerable and secure source side by side, and the recent activity of its feature with the evidence
line (or *blocked* in the patched build).

## Attacker tools

Everything on "your" side runs inside the range, on the simulated internet, and is driven from the dashboard. Details
and examples are in [docs/attacker-tools.md](docs/attacker-tools.md).

| Tool | Name NexaLink resolves | What you do with it |
|---|---|---|
| **Exploit server** | `exploit.oast.test` (ports 80 and 8080) | Edit up to 30 files: path, status, headers and body (HTML, SVG, feeds, JSON, CSV, text, or an empty body with a `Location`); see its access log |
| **Callbacks** | `<anything>.cb.oast.test` | See every HTTP request (source, method, path, headers, body) and every DNS query NexaLink's servers send there |
| **Address names** | `169.254.169.254.ip.oast.test`, `app.172-31-93-20.ip.oast.test` | A name that resolves to the address inside it |
| **Rebinding names** | `<label>[-<k>].<a-b-c-d>.<w-x-y-z>.rebind.oast.test` | The first *k* lookups (default 1) get the first address, every later one the second, all with TTL 0; a fresh label starts again |
| **DNS zone** | `<name>.zone.oast.test` | Your own A, AAAA and CNAME records with the TTL you choose |
| **Object storage** | `http://127.0.0.1:9080/storage/` | Use credentials you obtained, with `curl --aws-sigv4`, the signer in [docs/cloud-metadata.md](docs/cloud-metadata.md) or boto3 |

Any HTTP client works against NexaLink itself: a browser, `curl`, Burp Suite or a Python script. The Very Hard and
Insane labs expect a script; each ships a reference `solution.py` that uses only the Python standard library.

## Completion and modes

* **A lab is solved only by what NexaLink's own servers did**, never by what you typed: the dashboard's validator
  watches each feature's jobs (the connections the engine made and what the feature returned), the internal
  services' records (a plan changed, a role changed, an object read with credentials minted for that lab, a request
  that reached the callback listener) and Redis. A value you supplied yourself and the feature merely echoed does not
  count. Any encoding, client, name or redirect is fine.
* **Five kinds of completion**: a per-reset value shows up in what the feature returned (*value-disclosure*), an
  internal service recorded the lab's effect from the lab's own job (*target-event*), storage served the lab's object
  to credentials minted for its job (*credential-use*), the callback listener heard from the lab's job (*callback*),
  or a business action succeeded with a value only a blind oracle could give you (*blind-use*).
* **Another lab's bug never solves a lab.** Where the last step is a business action that takes a value you could
  have got elsewhere (a blind lab's connection or approval, REST-INS-02's release approval, GQL-INS-02's connectCi),
  it counts only after the lab's own vulnerable operation reached that value's place in the same reset.
* **Values change at every reset**, so a walkthrough's answers never solve a lab; *Reset lab* draws new ones and
  restores that lab's objects without touching other labs. *Reset all* also restores NexaLink's data. Your exploit
  files, DNS records and callback log are kept until you clear them, and dashboard progress is kept unless you clear
  it on the Progress page. Clearing progress does not reset the labs, and a solve from before the clear stays
  cleared; reset the lab and solve it again to record it anew.
* **Two builds of every lab are always loaded.** *Launch lab* runs the vulnerable build; *Run against the patched
  build* (or `./nexalink mode <lab-id> secure`) switches that lab only. NexaLink looks the same in both; the patched
  build refuses the forged request where the connection is made, the dashboard shows it as *blocked*, and the lab
  cannot be solved. `NEXALINK_DEFAULT_MODE=secure` in `.env` starts every lab in the patched build.
* A solve appears within a few seconds in the dashboard and as a small notification in NexaLink (an *On | Off*
  switch hides it).

## Tests

```bash
./nexalink test
```

runs every suite in a throwaway compose project (`nexalink-ssrf-test`) with its own subnets, random ports on
`127.0.0.1` and fresh volumes, and removes it afterwards whatever the result. The suites: host checks (launcher,
address checks, compose configuration, README, `main.py`), engine behaviour in each pinned image, unit tests of every
service, isolation (privileges, routes, egress, the host, the LAN, the real metadata address, other ranges, secrets),
every lab in both builds plus a benign use that must look the same in both, the Very Hard and Insane solutions, no lab
solved through another lab's bug, realism (no training wording in NexaLink), the solve notification, the attacker tools, the dashboard in both
themes at 1280 and 390 px, and cleared progress staying cleared. The run ends with one line, and passes only with nothing failed and nothing skipped:

```
TOTAL: <n> passed, 0 failed, 0 skipped
```

`NEXALINK_TEST_LAN_ADDRESS=<this machine's LAN address> ./nexalink test` also repeats the host and LAN probes with the
test copy bound to that address (it prints the address warning first). The host suite alone runs with
`python3 -m unittest discover -s tests/host -t . -p 'test_*.py'`.

## Security model

The labs hand you a server that makes requests for you, so every limit holds **whatever you make that server send**,
in both builds. In short (details in [docs/security-model.md](docs/security-model.md)):

* Only the gateway publishes ports, on `127.0.0.1` (or the one address you gave `up`). Every other network is an
  isolated internal Docker network with **no address on the host and no route out**; the gateway's own network has
  masquerading turned off.
* Fetch workers reach their own loopback, the internal targets and the simulated internet, and nothing else: not the
  host, your LAN, the internet, the real `169.254.169.254`, other ranges, the dashboard or any control interface.
* The metadata address is mapped inside each worker by one firewall rule set at start, after which the server process
  runs with **no capabilities**, an empty bounding set and `no-new-privileges`, on a read-only root filesystem.
* No secret of the range is inside a worker's environment or files, so `file://` labs find only the lab's own
  synthetic values. All data, people, companies, keys and credentials are invented; the cloud credentials open only
  the fake storage.
* There are no denial-of-service labs: one job runs at a time per worker, with timeouts, size caps, bounded port
  ranges and rate limits.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `Subnet already in use: …` | A VPN or another range uses that subnet. Change `EDGE_NET`, `FRONT_NET`, `APP_NET`, `CORP_NET`, `CONTROL_NET` or `INET_NET` in `.env` |
| `Port 9080 is already in use` | Free the port or change `APP_PORT` / `DASHBOARD_PORT` in `.env` |
| `Docker Engine 28 or newer is required` | Update Docker; isolated internal networks need Engine 28 |
| A lab shows *Starting* | The validator is re-seeding a service that restarted; it repairs itself within 30 s. `./nexalink reset <lab-id>` forces it |
| A lab will not solve | Check you are in the vulnerable build (the lab page shows it), the lab was not reset meanwhile, and the value came from NexaLink, not from your own input. Read the recent activity on the lab page |
| Services did not become ready | `./nexalink logs` and `./nexalink status`; then `./nexalink down` and `./nexalink up` for a clean start |

More in [docs/troubleshooting.md](docs/troubleshooting.md) and [docs/installation.md](docs/installation.md).

## Documentation

| Document | Contents |
|---|---|
| [architecture.md](docs/architecture.md) | Services, networks, the internal protocols and how both builds run side by side |
| [installation.md](docs/installation.md) | Installing, starting, binding to another address, updating and removing |
| [lab-catalog.md](docs/lab-catalog.md) | Every lab with its engine, feature and completion rule (generated from the manifests) |
| [ssrf-fundamentals.md](docs/ssrf-fundamentals.md) | What SSRF is, where it hides, how to find and confirm it |
| [url-parsing-reference.md](docs/url-parsing-reference.md) | How each engine in the range reads tricky URLs and addresses (measured) |
| [cloud-metadata.md](docs/cloud-metadata.md) | The instance metadata subset, tokens, credentials, storage and a standard-library SigV4 signer |
| [attacker-tools.md](docs/attacker-tools.md) | Exploit server, callbacks, DNS names and zone, storage access |
| [remediation.md](docs/remediation.md) | The nine rules of the secure build and how to apply them in Python, Node and PHP |
| [security-model.md](docs/security-model.md) | Isolation, hardening, secrets and what a full compromise of a lab can reach |
| [troubleshooting.md](docs/troubleshooting.md) | Common problems and their fixes |
| [MECHANICS.md](MECHANICS.md) | Every number that shapes a session: ports, subnets, limits, timeouts, value lengths, timers |

## License

[MIT](LICENSE) © 2026 Armour Infosec.

The Armour Infosec name and logo are trademarks of Armour Infosec and are not licensed under the MIT
licence. The fictional companies, people and data in this lab are invented for training.
