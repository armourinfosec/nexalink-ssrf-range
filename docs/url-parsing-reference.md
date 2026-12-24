# URL parsing reference

How the engines in this range read tricky URLs and addresses. Every row was **measured** in throwaway containers on
the exact versions the range uses, and the engine-behaviour suite re-checks each one in the pinned images on every
test run, so a library update that changes a quirk fails loudly.

Engines: Python **requests 2.34 / urllib3 2.8**, Python **`urllib.request`** (3.12), **pycurl 7.49 → libcurl 8.14**,
Node 24 **`http.get`** with legacy **`url.parse`**, Node 24 **`fetch`** (undici, WHATWG `URL`), PHP 8.4
**`parse_url`**, **ext-curl** and **`file_get_contents`**. For comparison, two clients the range does not use:
httpx and aiohttp.

## Alternative spellings of an address

| Input host | What the client connects to |
|---|---|
| `2130706433` (decimal), `0177.0.0.1` (octal), `0x7f.0.0.1`, `0x7f000001` (hex), `127.1` (short), `017700000001` | `127.0.0.1` with requests, `urllib.request` and pycurl (glibc `getaddrinfo` accepts them all). Python's `ipaddress.ip_address()` raises `ValueError` for every one, so a check built on it never sees a loopback address. httpx refuses the octal form; aiohttp refuses decimal, octal and short forms |
| `0`, `0.0.0.0`, `[::]` | The IPv4 or IPv6 loopback listener: Linux treats an unspecified destination as local |
| `%31%32%37.0.0.1` (percent-encoded) | `urlsplit().hostname` keeps the encoded text; requests, `urllib.request` and pycurl connect to `127.0.0.1`; httpx and aiohttp fail |
| `127.0.0.1.` and `127.0.0.1%2e` (trailing dot) | Only libcurl connects |
| `[::1]`, `[0:0:0:0:0:0:0:1]`, `[::ffff:127.0.0.1]`, `[::ffff:7f00:1]` | Every client connects to loopback (IPv6 is enabled inside the containers) |
| A name with only an AAAA record `::ffff:<IPv4>` | `socket.gethostbyname` fails; `getaddrinfo` returns the mapped address; requests connects to the IPv4 target |

**Python `ipaddress` and IPv4-mapped addresses (3.12):** `::ffff:127.0.0.1` is `is_loopback` and `is_private`,
`::ffff:a9fe:a9fe` is `is_link_local`. A check built on `ipaddress` catches mapped forms; a hand-written IPv4-only
check does not.

## Parsers that disagree

| URL | Who sees what |
|---|---|
| `http://127.0.0.1:8081\@allowed.example/` | `urlsplit().hostname` is `allowed.example`; urllib3's `parse_url` gives host `127.0.0.1`, port 8081, path `/%5C@allowed.example/`; **requests connects to `127.0.0.1:8081`**; curl reads it the other way |
| `http://allowed.example@127.0.0.1:8081/` | requests, pycurl, Node `http.get` and PHP curl connect to `127.0.0.1` (the part before `@` is user info); Node `fetch` refuses URLs with credentials |
| `http://127.0.0.1:8081#@allowed.example/`, `…?@allowed.example/` | Every parser agrees on `127.0.0.1` |
| Node WHATWG `URL` vs legacy `url.parse` | WHATWG turns `2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1` and `%31%32%37.0.0.1` into `127.0.0.1`; legacy `url.parse` keeps the raw string (and gives an empty host for the percent-encoded one); `http.get` connects to `127.0.0.1` in every case |
| PHP `parse_url` vs libcurl: `http:/127.0.0.1:8081/` | `parse_url` finds no host; curl connects to `127.0.0.1` |
| PHP `parse_url` with decimal, octal and hex hosts | `parse_url` keeps them as written; curl and `file_get_contents` connect to `127.0.0.1` |

## Schemes

| Behaviour | Result |
|---|---|
| libcurl 8.14 protocols | `dict`, `file`, `ftp(s)`, `gopher(s)`, `http(s)`, `imap(s)`, `ldap(s)`, `mqtt`, `pop3(s)`, `rtmp*`, `rtsp`, `scp`, `sftp`, `smb(s)`, `smtp(s)`, `telnet`, `tftp`, `ws(s)` |
| `gopher://cache:6379/_<RESP or inline commands>` | Redis runs them and the reply comes back to the client; ACL limits still hold |
| `gopher://<http-host>:8080/_POST%20/internal/…%20HTTP/1.1%0D%0A…` | A complete POST with headers and body arrives at the internal HTTP service |
| `dict://cache:6379/SET:nexalink.flags.ws7.beta:1` | curl sends `CLIENT libcurl 8.14.1` (Redis answers with an error), then `SET nexalink.flags.ws7.beta 1` (`+OK`), then `QUIT`: one command per request, arguments split on `:` |
| HTTP `POST` straight to Redis | The connection is closed (Redis's cross-protocol guard) |
| Scheme case in libcurl | `FiLe:///etc/hostname` works; `GOPHER://…%0D%0A…` is rejected ("Bad gopher selector"); only a lower-case `gopher://` URL given directly carries CR/LF |
| feedparser 6.0 | `parse(url)` fetches over HTTP itself, and `parse('file:///…')` reads local files. Given bytes, it resolves no external entity and makes no request (so there is no XXE through feeds) |

## Redirects

| Client | Behaviour |
|---|---|
| libcurl (default redirect protocols) | A `302` to `dict:`, `gopher:` or `file:` is refused ("disabled (in redirect)") |
| libcurl with `CURLOPT_PROTOCOLS_STR "http,https"` | Redirects to other schemes stay refused even when the redirect list is `all` |
| libcurl with the protocol list left at its default **and** `CURLOPT_REDIR_PROTOCOLS_STR "all"` | The redirect reaches `dict:`, `gopher:` (with CR/LF) and `file:` |
| requests | `302`/`303` turn a `PUT` into a `GET`; `307`/`308` keep the method, body and custom headers; `Authorization` is dropped when the host changes, other headers are kept; a redirect to `gopher:` raises `InvalidSchema` |
| `urllib.request` | Refuses a redirect to `file:` |

## Renderers and browsers

| Engine | What it fetches |
|---|---|
| WeasyPrint 70 | `<img>`, stylesheets, `@import`, CSS `url()`, `<object>`, `<embed>`, inline `<svg><image href>`; **`<link rel="attachment" href>` and `<a rel="attachment" href>` are fetched and embedded in the PDF** (HTTP and `file:`). `<iframe>` and `<script>` are ignored; an SVG loaded through `<img>` does not fetch its own `<image>`; entities in SVG are not resolved |
| Chromium with Playwright (no sandbox inside a hardened container) | A page on one private address can frame another private address (the frame's text is readable), read a CORS-enabled internal response with `fetch`, send `no-cors` requests and follow a `302` to an internal address; no Private Network Access preflight between private addresses |

## GraphQL

graphql-core 3.3: a custom scalar's `parse_value` (variables) and `parse_literal` (inline values) are separate code
paths, so a check in one does not cover the other. With introspection disabled, field suggestions remain ("Did you
mean …?").

## DNS

Docker's embedded resolver forwards unknown names to the range's DNS server and does not cache TTL-0 answers, so a
rebinding name behaves the same way on every attempt.
