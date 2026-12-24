# RED-01 · A trusted partner's redirect

**Account:** `priya.nair` (Bluefin Analytics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Sign in as `priya.nair` and open **Spaces → #general** (`/spaces/1`). The *Link previews* panel says the
   workspace unfurls links from trusted domains only, and lists `www.northwind-news.example`.
2. Post `Worth a read: http://www.northwind-news.example/articles/freight-outlook-2027`. The message gets a card
   with the article's title and description.
3. Post a link to another host, for example `http://admin.nexalink.internal/audit/latest`. No card: the host is not
   trusted.

## 2. Find a redirect on the trusted site

The dashboard's *Attacker tools* page lists what the partner sites offer. Northwind News has a redirector:
`http://www.northwind-news.example/out?url=<address>` answers `302 Found` with `Location: <address>`.

## 3. Send the unfurl through it

Post this message:

```
POST /spaces/1/messages
body=Digest: http://www.northwind-news.example/out?url=http://admin.nexalink.internal/audit/latest&csrf_token=<token>
```

The host of the link is trusted, so the previews service fetches it, follows the 302 to the Ops Console and builds
the card from that page. The card's title is *Audit digest (latest) · NexaLink Ops Console* and its description
contains `Digest reference: <reference>`. The dashboard marks the lab solved.

## 4. What the patched build does

The patched build still checks the trusted-domain policy, then fetches with `safe_fetch`, which follows redirects
itself and checks every hop: the second hop resolves `admin.nexalink.internal` to a private address and is refused.
The message is posted without a card, and the dashboard shows the attempt as blocked. Links to Northwind articles
still unfurl.
