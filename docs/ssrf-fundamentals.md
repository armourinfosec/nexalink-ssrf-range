# SSRF fundamentals

**Server-side request forgery (SSRF, CWE-918)** happens when an application fetches a URL, or connects to a host and
port, that an attacker can influence, and the request goes somewhere the attacker could not reach directly. The server
becomes the attacker's proxy, with the server's network position and the server's trust.

## Why it matters

A server usually sits where you cannot: next to internal admin consoles, databases, caches, build servers, metadata
services and other micro-services that trust the internal network. An SSRF lets you:

* **read** internal pages and APIs (consoles on `127.0.0.1`, an internal wiki, a config service);
* **act** on internal services that trust their callers (upgrade a plan, change a role, approve a release);
* **steal cloud credentials** from the instance metadata service at `169.254.169.254`, then use them against storage;
* **talk other protocols** where the client speaks them (`gopher://` to Redis or to raw HTTP, `dict://`, `file://`);
* **map the network**: which hosts and ports exist, from answers, errors or timing;
* **pivot**: chain a second weakness reachable only from inside.

## Where it hides in a product like NexaLink

Any feature that takes a URL, a host name or something that becomes a URL later:

| Feature | Typical input |
|---|---|
| Webhooks and "send test" buttons | the endpoint URL, sometimes the method and headers |
| Link previews, unfurls, oEmbed | the link you paste |
| Imports and sync sources | a CSV, JSON or calendar URL, an OPML file full of URLs |
| Feeds and feed discovery | the feed URL, links inside the page, enclosures |
| Connectors and monitors | a base URL, a schema URL, an OAuth discovery URL, a URL to watch |
| Avatars, logos, image proxies | an image URL, an SVG that references other files |
| PDF exports and screenshots | HTML you control: stylesheets, images, frames, attachments, scripts in a headless browser |
| Request headers and protocol metadata | `Referer`, callback headers, SOAP `wsa:ReplyTo` |
| Stored values | a URL saved now and fetched later by a background job (second-order) |

## The kinds you meet in the range

| Kind | What you see | How you confirm it |
|---|---|---|
| **Full-response** | The feature shows what it fetched (a preview card, a delivery log, imported rows, a PDF) | Point it at a page you control on the exploit server, then at an internal page |
| **Partial** | Only a title, a status, a size, an error class | Compare answers for an existing and a missing host or port |
| **Blind** | Nothing comes back | A request or DNS query on the callback listener; timing; a side effect you can observe elsewhere |
| **Second-order** | The fetch happens later, for example on a schedule or on someone else's action | Store the value, trigger the job, watch the callback log |

## A method that works

1. **Find every place a URL goes in.** Forms, API fields, imported files, headers, things the server derives from
   your input.
2. **Prove the server fetches.** Use a fresh callback host (`<label>.cb.oast.test`) and watch the Callbacks page:
   the source address, method, headers and the client's `User-Agent` tell you which engine you are talking to.
3. **Learn the engine.** Each client parses URLs, resolves names, follows redirects and speaks protocols
   differently. [url-parsing-reference.md](url-parsing-reference.md) lists what was measured for every engine here.
4. **Aim inward.** Loopback first (`127.0.0.1`, `localhost`, `[::1]`), then internal names, then the metadata
   address. Read what comes back, or compare error classes and timings.
5. **Get past the filter.** Alternative address forms, IPv6 and IPv4-mapped addresses, parser confusion, redirects
   from a host the filter allows, DNS rebinding, and schemes the filter forgot.
6. **Turn access into impact.** Read the secret, make the internal call, use the credentials. In this range a lab
   counts as solved only when NexaLink's own servers did it.

## Why filters fail

Filtering the **string** of a URL never matches what the **connection** does:

* The same address has many spellings: `2130706433`, `0177.0.0.1`, `0x7f.1`, `127.1`, `[::ffff:127.0.0.1]`, a
  percent-encoded host, or a name that resolves to it.
* Two parsers can read one URL differently: the filter sees one host, the client connects to another.
* A name can resolve to a public address when checked and to an internal one when used (DNS rebinding).
* A redirect hands a checked URL on to an unchecked one.
* A stored URL is checked when saved but fetched later, after it or its DNS changed.

The fix is to decide **where a request may go after resolution, at connection time, on every hop**, which is what
the patched build does ([remediation.md](remediation.md)).

## Terms

| Term | Meaning |
|---|---|
| Loopback | `127.0.0.0/8` and `::1`: the server talking to itself |
| Link-local | `169.254.0.0/16` and `fe80::/10`; the cloud metadata service lives at `169.254.169.254` |
| Private | RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT `100.64/10`, IPv6 ULA `fc00::/7` |
| IMDS | Instance metadata service: per-instance data and role credentials for the code running on it |
| IMDSv2 | The token-protected variant: `PUT /latest/api/token` first, then the token in a header |
| OAST | Out-of-band application security testing: you make the target contact a host you watch |
| DNS rebinding | A name whose answer changes between the check and the use |
| Gopher | An old protocol whose URLs let you send almost arbitrary bytes to a TCP port |
