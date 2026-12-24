# GQL-VH-01 · Ten requests a minute

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

The debug page listens on `127.0.0.1:<port>` inside the previews service, with the port drawn from 20000 to 20999
at every reset. Its `<title>` is `previews debug · <token>`.

## 1. The field and its limits

Introspection (or the field's description) shows `preview(url: String!): PreviewCheck` with `ok` and `title`, and
*Limited to 10 requests every 10 minutes and 50 fields a request.* With an API key:

```graphql
{ preview(url: "http://127.0.0.1:20000/") { ok title } }
```

answers `{"ok": false, "title": null}` at once: nothing listens there, and nothing stops a loopback address. Every
request that uses `preview` spends one of your 10; the eleventh gets *Too many preview requests.*

## 2. Aliases, and the cost counter

Aliases repeat a field: `a: preview(url: "…:20000/") { ok title } b: preview(url: "…:20001/") { ok title }`. Each
alias costs 3 fields (`preview`, `ok`, `title`), so 17 aliases already exceed 50:

```
This request selects 60 fields; preview requests are limited to 50.
```

Move the same aliases into a named fragment:

```graphql
query Scan { ...Ports }
fragment Ports on Query {
  p20000: preview(url: "http://127.0.0.1:20000/") { ok title }
  p20001: preview(url: "http://127.0.0.1:20001/") { ok title }
  # … up to p20249
}
```

The request is accepted: the counter walks the operation's own selection set and never follows `...Ports`, so the
fragment's 750 fields cost nothing. Each alias is a separate fetch by the previews service.

## 3. Scan the range in four requests

Send four such requests, 250 ports each (20000–20249, 20250–20499, 20500–20749, 20750–20999). Closed ports answer
`ok: false`; one alias answers `{"ok": true, "title": "previews debug · <token>"}`. The dashboard marks the lab
solved. Including the two probes above, the scan uses six of the ten requests.

`solution.py` in this folder runs exactly these steps:

```
python3 solution.py --app http://127.0.0.1:9080 --academy http://127.0.0.1:9090 --user maya.chen --password '<password>'
```

## 4. What the patched build does

Two things change. The cost counter expands fragment spreads, so the fragment request costs 750 fields and is
refused before anything is fetched. And `preview` fetches through `safe_fetch`, which refuses every loopback
address whatever its port, so even single previews of `127.0.0.1` return `ok: false` without a connection. The
dashboard counts those refused previews as blocked.
