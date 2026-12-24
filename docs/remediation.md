# Remediation

Every lab's patched build fixes the root cause **where the connection is made**: one policy decides where a
server-side request may go, after name resolution and at connection time, on every hop, and at the moment a stored
value is used. Input filtering (denylists, regular expressions, prefix checks, WAF rules) is never the fix. Where a
lab's vulnerable code has such a filter, the patched code may keep it for the user's comfort, but the guarantee comes
from the policy below.

## One destination policy

`services/_shared/policy.json`, read by the Python, Node and PHP implementations:

```json
{ "schemes": ["http", "https"], "ports": [80, 443, 8080],
  "allow_networks": ["${INET_NET}.0/24"],
  "deny_addresses": ["NexaLink's own addresses on that network"],
  "max_redirects": 3, "connect_timeout_s": 5, "total_timeout_s": 10, "max_bytes": 2097152 }
```

In production this would read **"global unicast addresses only"** (in Python, `ipaddress.ip_address(x).is_global`
after unwrapping). Inside the range the simulated internet is a documentation block, which `ipaddress` counts as
private, so `allow_networks` names that block instead and stands for "the internet", and `deny_addresses` removes
NexaLink's own addresses on it. Everything else is refused: loopback, RFC 1918, link-local (including
`169.254.169.254`), CGNAT, unspecified, multicast, reserved, and every IPv6 range, after unwrapping.

## The nine rules

`safe_fetch(url, method, headers, body, purpose)` applies the same rules in all three languages.

| # | Rule | Python | Node | PHP |
|---|---|---|---|---|
| R1 | **Parse once, with one parser**, then build the request from the parsed parts, never from the original string. Refuse user info, backslashes, control characters, empty hosts, non-canonical IPv4 literals and any scheme outside the policy | A strict RFC 3986 parser (urllib3's `parse_url` plus checks); the URL is reassembled from its parts | WHATWG `URL`; `url.parse` is never used | A strict parser of its own; `parse_url` is never trusted |
| R2 | **Resolve once**: both address families, every address classified; refuse if **any** address is denied (no "first address wins") | `socket.getaddrinfo(host, port, AF_UNSPEC, SOCK_STREAM)` | `dns.promises.lookup(host, {all: true})` | A and AAAA records through a small resolver helper (`gethostbynamel` is IPv4 only) |
| R3 | **Classify the address, not the name**: unwrap IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible, NAT64 (`64:ff9b::/96`), 6to4 and Teredo to the embedded IPv4, then apply the policy | `ipaddress` with explicit unwrapping | `net.BlockList` with the same unwrapping | `inet_pton` plus a range table |
| R4 | **Pin the connection** to the address that was checked, so nothing resolves again (this is what defeats DNS rebinding) | A transport adapter that connects to the checked IP and sends the original `Host` | `http.Agent({lookup})` returning only the checked address; `fetch` with an undici `Agent({connect: {lookup}})` | `CURLOPT_RESOLVE host:port:ip`, and a pre-request callback comparing `CURLINFO_PRIMARY_IP` with the checked address before any byte is sent |
| R5 | **Only HTTP and HTTPS reach the wire**, on every hop | requests only (no `urllib.request` openers, no pycurl) | `http` / `https` only | `CURLOPT_PROTOCOLS_STR` and `CURLOPT_REDIR_PROTOCOLS_STR` both `"http,https"`; never a URL in `file_get_contents` |
| R6 | **Redirects by hand**: automatic following off; each `Location` goes through R1 to R5 again; at most 3; `303` becomes `GET`; custom headers and `Authorization` are dropped when the origin changes | `allow_redirects=False` and a loop | `redirect: 'manual'` and a loop | `CURLOPT_FOLLOWLOCATION 0` and a loop |
| R7 | **Limits**: 5 s to connect, 10 s in total, 2 MB per response, content types per purpose (`image/*` for avatars, feed types for feeds, JSON for JSON imports …) | | | |
| R8 | **Uniform answers**: one error, *"We couldn't fetch that URL."*, for every failure class; no internal addresses, ports, timings or response excerpts in errors. Features whose answer could be an oracle (verification, keyword checks, reachability) answer asynchronously after a fixed delay and say only what the feature needs | | | |
| R9 | **Validate at use time**: a stored URL (webhook, avatar, feed, referrer, template, mirror, integration bundle) is checked when saved, for comfort, and **checked again at every use**. Destinations taken from request headers or protocol metadata (`Referer`, callback headers, `wsa:ReplyTo`, `wsa:FaultTo`) are never fetched unless the workspace registered and verified that endpoint beforehand | | | |

Machine reasons for a refusal (for logs and the dashboard's *blocked* line, never for the user): `scheme`, `parse`,
`userinfo`, `host`, `resolve`, `address`, `port`, `redirect`, `limit`, `type`, `network`, `status`.

## Why each rule matters

| Attack | The rule that stops it |
|---|---|
| `2130706433`, `0177.0.0.1`, `127.1`, `%31%32%37.0.0.1` | R1 refuses non-canonical literals; R3 classifies the resolved address anyway |
| `[::ffff:127.0.0.1]`, NAT64 and 6to4 forms | R3 unwraps to the embedded IPv4 |
| `http://allowed.example@127.0.0.1/`, `http://127.0.0.1\@allowed.example/` | R1 refuses user info and backslashes, and builds the request from one parse |
| A name that resolves to an internal address | R2 and R3 classify every resolved address |
| DNS rebinding | R4: the connection goes to the checked address; nothing resolves twice |
| A redirect to an internal address or another scheme | R5 and R6: every hop is checked again |
| `gopher://`, `dict://`, `file://` | R5 |
| Port scanning, response-size or timing oracles | R7 and R8 |
| A stored URL that changes later, a header that names a destination | R9 |

## Renderers and parsers

* **WeasyPrint**: `HTML(…, url_fetcher=policy_url_fetcher)`, which serves `data:` itself, sends `http(s)` through
  `safe_fetch` and refuses everything else (`file:` included), so stylesheets, images and attachments obey the
  policy.
* **Chromium**: launched with a per-job proxy that applies `safe_fetch` to every request (`--proxy-server`, with
  `--proxy-bypass-list=<-loopback>` so even loopback goes through it), plus `--disable-features=DnsOverHttps` and
  `--dns-prefetch-disable`. Frames, subresources, `fetch`, redirects and WebSockets all pass the policy; a Playwright
  `route` handler is kept as a second layer.
* **Feeds and XML**: feedparser only ever receives bytes, never a URL or a path. XOP `xop:Include` references must be
  `cid:` URIs naming a part of the same message, as the XOP specification requires. lxml keeps
  `resolve_entities=False`, `no_network=True` and `load_dtd=False` in both builds.

## Defence in depth (not changed by the patched build)

The internal services in the range trust the network, as many real ones do. In a real company each of these should be
fixed too, but the patched build changes only the code that makes the request, so each lab's patched build is a fair
test of the SSRF fix alone:

* **Authenticate internal services.** The Ops Console has no login; the config service sends
  `Access-Control-Allow-Origin: *`; Redis's `default` user has no password. An SSRF that reaches them should still
  need credentials.
* **Harden the metadata service.** Require IMDSv2 (session tokens) with a hop limit of 1, scope each role to what the
  workload needs, and block `169.254.169.254` for workloads that do not need it.
* **Restrict egress at the network layer.** Fetching services should have no route to internal networks they do not
  need; a forward proxy with an allowlist is easier to audit than application code.
* **Do not leave consoles on loopback.** A debug console on `127.0.0.1` is reachable by any SSRF in the same process
  or container.
* **Remove protocols you do not use.** Build libcurl (or configure it) with HTTP and HTTPS only.
* **Keep secrets out of reach.** Not in environment variables or readable files of a process that fetches URLs.

## Checklist for your own code

1. Find every place a URL, host or port reaches a network client, including stored values, headers, imported
   documents and renderers.
2. Send all of them through one safe fetch function; ban direct use of network clients elsewhere (a static test is
   cheap).
3. Decide by **resolved address**, at connection time, on every hop, with one parser.
4. Give one answer for every failure.
5. Test it with the forms in [url-parsing-reference.md](url-parsing-reference.md), against your exact library
   versions, and keep those tests in your build.
