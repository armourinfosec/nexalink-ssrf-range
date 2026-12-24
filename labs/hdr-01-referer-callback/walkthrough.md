# HDR-01 · The analytics follow your Referer

**Account:** `maya.chen` (to read Insights) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Sign in as `maya.chen` and open **Links → Coastal survey design outlook** (`/links/1`). The *Short links* row
   lists `/l/98q6qt`.
2. Open the **Insights** tab: each referrer has a host, a page title, visits and when it was last seen.

## 2. Visit the short link with your own Referer

Short links are public, so no session is needed. Pick a fresh name under `cb.oast.test` (every request and DNS
query for it is logged on the dashboard's **Callbacks** page):

```
curl -s -o /dev/null -H 'Referer: http://maya-test-1.cb.oast.test/blog/post' http://127.0.0.1:9080/l/98q6qt
```

## 3. Watch the callback arrive

About two seconds later, the **Callbacks** page shows a DNS query and an HTTP request for
`maya-test-1.cb.oast.test`, `GET /`, with the previews service's address as the source and the user agent
`NexaLinkPreviews/3.8`. The previews service fetched the referring site's home page to find its title. The dashboard
marks the lab solved. The new row on **Insights** shows the host, and the title of whatever page your callback host
served.

## 4. What the patched build does

The visit is still counted, and the referrer host still appears on Insights, but nothing is fetched: the previews
service refuses to use a URL from a visitor's header (R9), and the title column is filled only from links members
saved themselves. No callback arrives, and the dashboard shows the refused job as blocked.
