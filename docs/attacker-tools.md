# Attacker tools

Everything on your side of an SSRF runs **inside the range**, on its simulated internet, and is driven from the
dashboard at `http://127.0.0.1:9090`. No lab needs the internet, a DNS change on your machine or a hosts-file entry:
NexaLink's servers resolve every name below through the range's own DNS server.

The status pills at the top of the dashboard say whether the tools are up: *Callbacks ready* and *Exploit server
ready*.

## Exploit server: `exploit.oast.test`

A web server you control, on ports **80** and **8080**. The *Exploit server* page edits up to **30 files**, each with:

| Field | Meaning |
|---|---|
| Path | Starts with `/`, no spaces, `?` or `#` (for example `/r`, `/feed.xml`, `/logo.svg`) |
| Status | 100 to 599. A `301`, `302`, `303`, `307` or `308` with a `Location` header makes a redirect |
| Headers | One `Name: value` per line (`Content-Type: image/svg+xml`, `Location: http://…`, `Access-Control-Allow-Origin: *`) |
| Body | Up to 64 KB: HTML, SVG, RSS or Atom, JSON, CSV, calendar, plain text, or empty |

The page also shows the server's access log (the last 300 requests): who fetched which file, when, with which
headers. That tells you which NexaLink engine fetched it and whether it followed your redirect.

Typical uses: a redirect from an allowed host to an internal address; an HTML page, stylesheet or SVG that a renderer
fetches and that references internal resources; a feed whose items point inward; a JSON document a connector trusts.

## Callback listener: `<anything>.cb.oast.test`

Any host name under `cb.oast.test`, any path, any method, on ports 80 and 8080. The *Callbacks* page lists the last
500 events:

* every **HTTP request**: time, source address, method, path, headers and body;
* every **DNS query** for a name under `cb.oast.test`: time, source, name and type.

Use a fresh label for each attempt (`t1a2b.cb.oast.test`, `run7.cb.oast.test`) so you can tell them apart. A DNS query
with no HTTP request means the server resolved the name but did not connect (or could not); an HTTP request shows
which headers it sends, including any it should not. *Clear* empties the list.

## Address names: `*.ip.oast.test`

Names that resolve to the address written inside them (A records, TTL 0):

| Name | Resolves to |
|---|---|
| `169.254.169.254.ip.oast.test` | `169.254.169.254` |
| `127-0-0-1.ip.oast.test` | `127.0.0.1` |
| `app.172-31-93-20.ip.oast.test` | `172.31.93.20` (anything before the last dashed label is ignored) |

The address is the last four labels, or one dashed label, before `ip.oast.test`. Useful when a filter accepts names but
refuses IP literals, or checks the name and not the address it resolves to.

## Rebinding names: `*.rebind.oast.test`

Deterministic DNS rebinding with no waiting:

```
<label>[-<k>].<a-b-c-d>.<w-x-y-z>.rebind.oast.test
```

* The first *k* A queries for that exact name (default 1, at most 99) answer `a.b.c.d`; every later query answers
  `w.x.y.z`. All answers have TTL 0, and the range's resolvers do not cache them.
* A fresh label starts a fresh counter, so every attempt behaves the same way: `try1.203-0-113-10.127-0-0-1.rebind.oast.test`
  first resolves to `203.0.113.10` (the exploit server, an allowed address), then to `127.0.0.1`.
* `-<k>` sets how many first answers you need, for code that resolves the name more than once before it connects:
  `try2-2.203-0-113-10.169-254-169-254.rebind.oast.test`.
* The *DNS* page's query log shows which answer each query got.

## Your DNS zone: `*.zone.oast.test`

The *DNS* page creates records under `zone.oast.test`: **A**, **AAAA** and **CNAME**, with a TTL from 0 to 86,400
seconds. Use it for manual rebinding over time (change an A record between a check and a later use), for a name that
has only an AAAA record, or for a CNAME that points at an internal name. The query log lists the last 500 queries.
*Clear* removes every record you made.

## Partner sites

The third-party sites NexaLink integrates with are also on the simulated internet, and some of their features are
useful to you: for example the news site's redirect (`www.northwind-news.example/out?url=`) and the CDN's
(`cdn.brightpixel.example/r?u=`), which an allowlist may trust.

## Object storage

Credentials you obtain from the metadata service work on the range's storage at
`http://127.0.0.1:9080/storage/`, with `curl --aws-sigv4`, the standard-library signer or boto3: see
[cloud-metadata.md](cloud-metadata.md).

## Your own clients

Anything that speaks HTTP works against NexaLink at `http://127.0.0.1:9080`: a browser, `curl`, Burp Suite or a
script. The REST API takes API keys (*Settings → API keys*), the SOAP services publish WSDLs (`/soap/<Service>?wsdl`),
and GraphQL is at `/graphql`. The Very Hard and Insane labs each ship a `solution.py` (standard library only) that
takes `--app`, `--academy`, `--user` and `--password`.

## What is kept by a reset

Exploit files, DNS records and the callback log are **yours**: a lab reset keeps them, and each page's *Clear* button
removes them. A reset changes the lab's values, so a value you put in a file from an earlier attempt does not solve a
lab (a value that only appears because you supplied it never counts).
