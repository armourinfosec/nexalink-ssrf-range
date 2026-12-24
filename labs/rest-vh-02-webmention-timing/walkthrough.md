# REST-VH-02 · Only processing_ms

**Account:** `maya.chen` (API key from **Settings → API keys**) · **Target:** the unlisted finance host from BAS-03
(`<CORP_NET>.187`), ports 10000-10999

## 1. Find the endpoint

Open any of the workspace's short links (`/l/<code>`) without signing in. The answer carries
`Link: <…/api/v2/webmentions>; rel="webmention"`. A webmention says "page `source` links to your page `target`":

```
POST /api/v2/webmentions   source=http://exploit.oast.test/mention.html&target=http://127.0.0.1:9080/l/<code>
```

answers `202` with a `status_url`. NexaLink fetches the source in the background and checks that it links to the
target.

## 2. What the status tells you

Put `/mention.html` on the exploit server with a link to your short link: the status becomes `verified`, with
`processing_ms`. A source that does not link to you is `rejected`. That is all the status says, whatever the source
answered, but `processing_ms` is how long the fetch took. A closed port on the finance host
(`http://172.31.93.187:1/`) is rejected in a few milliseconds.

## 3. Time the ports

Send one webmention per port, `source=http://172.31.93.187:<port>/`, for 10000-10999, then read every status. All
are `rejected`. One takes about a second (`processing_ms` ≈ 1050) while the others take a few ms: the finance
team's link archive waits before it answers.

## 4. Use what you found

Settings → Workspace shows the link archive as not connected, with three connection attempts. Connect it on the port
you found:

```
PATCH /api/v2/workspace   {"archive": {"port": <port>}}
```

The archive connects, and the dashboard marks the lab solved. Guessing would need far more than three attempts.

`solution.py` in this folder does all of it: `python3 solution.py --password <password>`.

## 5. What the patched build does

The source is fetched through `safeFetch`, which refuses private addresses (blocked on the dashboard). The status no
longer shows `processing_ms`, and every result is published after the same fixed delay, so neither the answer nor
its timing says anything about the address. Webmentions from public pages are verified as before.
