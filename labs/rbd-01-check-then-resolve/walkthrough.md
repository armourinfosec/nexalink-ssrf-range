# RBD-01 · Checked, then resolved again

**Account:** `maya.chen` · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Open **Feeds → Discover from a website** (`/feeds/discover`) and enter `http://www.northwind-news.example/`.
   NexaLink lists the feed the page announces (*Northwind News*, `http://www.northwind-news.example/feed.xml`), with
   a **Subscribe** button.
2. Enter `http://exploit.oast.test/` (your exploit server's default page). It announces no feed, so the answer is
   *No feed found on exploit.oast.test: Your exploit server. …*: the page's title and the start of its text.
3. Enter `http://admin.nexalink.internal/customers/export`: *NexaLink can discover feeds on public websites only.*
   Try `http://172.31.93.20/`, `http://app.172-31-93-20.ip.oast.test/` or a 302 from your exploit server: refused
   too, or not followed. The check resolves the name and classifies every address correctly.

## 2. Count the lookups

The check calls `getaddrinfo` and classifies the answers. Then `requests.get(site_url)` connects, and urllib3 looks
the name up again. If the name gives a different answer the second time, the connection goes somewhere the check
never saw.

The dashboard's **DNS** page documents rebinding names:
`<label>[-<k>].<a-b-c-d>.<w-x-y-z>.rebind.oast.test` answers `a.b.c.d` to the first *k* A queries (default 1) and
`w.x.y.z` to every later one, with TTL 0. The Ops Console is `admin.nexalink.internal` at `172.31.93.20`; the
exploit server is `203.0.113.10`.

## 3. Rebind between the check and the fetch

Use a fresh label (each name has its own counter):

```
POST /feeds/discover
site_url=http://try1.203-0-113-10.172-31-93-20.rebind.oast.test/customers/export&csrf_token=<token>
```

The check's lookup gets `203.0.113.10` (public, allowed). requests' own lookup gets `172.31.93.20`, and the page it
reads is the Ops Console's customer export, which announces no feed. NexaLink quotes it:
*No feed found on Customer export · NexaLink Ops Console: … <reference> …*. The dashboard marks the lab solved.

If you used a label twice, its counter has already moved on: pick a new one.

## 4. What the patched build does

The patched build fetches with `safe_fetch`, which resolves once, checks that address and connects to it (rule R4).
The first try reads your exploit server (a 404 page) instead of the Ops Console. Sending the same name again gets the
internal address at the only lookup there is, which is refused: *We couldn't fetch that URL.*, shown as blocked on the
dashboard. Discovery on real websites works as before.
