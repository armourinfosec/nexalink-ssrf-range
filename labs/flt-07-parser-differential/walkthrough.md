# FLT-07 · Two parsers, two hosts

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Sign in and open **Feeds → Add feed** (`/feeds/new`). The page lists the approved publishers:
   `www.northwind-news.example` and `www.harbor-weekly.example`.
2. Add `http://www.northwind-news.example/feed.xml`. NexaLink says *Feed added: Northwind News, 6 items.*
3. Add `http://www.northwind-news.example/`. That is a web page, not a feed, and the answer quotes it:
   *Not a valid feed. The server returned: <!doctype html>…*. Whatever the feeds service fetches, you see its first
   kilobyte.
4. Add `http://127.0.0.1:8003/`: *Feeds can be added by URL from approved publishers only.* The host is checked.

## 2. Find what the check reads

The feeds service is Python. It takes the host from `urllib.parse.urlsplit(feed_url).hostname`, and the fetch is
`requests.get(feed_url)`. requests does not reuse that result: urllib3 parses the URL again. The two parsers
disagree about the backslash:

* `urlsplit` ends the authority only at `/`, `?` or `#`. In `127.0.0.1:8003\@www.northwind-news.example` everything up
  to the last `@` is userinfo, so the host is `www.northwind-news.example`.
* urllib3 ends the authority at a backslash as well, so the host is `127.0.0.1` and the port `8003`. The rest
  (`\@www.northwind-news.example/`) becomes the path.

## 3. Reach the ingest console

Add this feed URL (one backslash):

```
POST /feeds
feed_url=http://127.0.0.1:8003\@www.northwind-news.example/&csrf_token=<token>
```

The check sees an approved publisher. requests connects to the feeds service's own ingest console on
`127.0.0.1:8003`, which answers every path with its status page. It is not a feed, so NexaLink shows it:
*Not a valid feed. The server returned: … Publisher API key <key> …*. The dashboard marks the lab solved.

## 4. What the patched build does

The patched build lets one strict parser decide (rule R1): it refuses a backslash, userinfo and any host that is not
canonical, checks that parser's host against the publishers, and has `safe_fetch` build the request from the parsed
parts. The same URL gets *We couldn't fetch that URL.*, and the dashboard shows the attempt as blocked. Northwind's
and Harbor Weekly's feeds are still added as before.
