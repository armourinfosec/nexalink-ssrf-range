# REST-INS-02 · Rebind, ask, approve

**Account:** `maya.chen` (owner; API key from **Settings → API keys**) · **Target:** the build server,
`ci.nexalink.internal:8080` (`<CORP_NET>.30`)

## 1. Find the verbose check

The monitor list's script calls `POST /api/v2/monitors/check?verbose=1` with `{"url", "keyword"}`. With a keyword,
the answer adds `keyword_found: true/false`: a one-bit oracle on the page's content.

```json
{"url": "http://ci.nexalink.internal:8080/api/releases/pending", "keyword": "releases"}
```

answers `422` *That address can't be monitored.* The check resolves the name and refuses private addresses.

## 2. Rebind

The check resolves the name, and then the HTTP client resolves it again to connect. Use a rebinding name from the
outside DNS: `<label>.<first-address>.<second-address>.rebind.oast.test` answers the first address once, then the
second (TTL 0):

```
http://q1x1.203-0-113-10.172-31-93-30.rebind.oast.test:8080/api/releases/pending   keyword "releases"
```

The check sees the exploit server, the request lands on the build server, and `keyword_found` is `true`. Each name
rebinds once, so use a fresh label for every check.

## 3. Read the approval key

`/api/releases/pending` is compact JSON: `…"approval_key":"<8 characters>"…`. Grow the keyword one character at a
time (`"approval_key":"a`, `"approval_key":"b`, … from `a-z2-7`), with a fresh name each time. About a hundred checks
give the whole key.

## 4. Approve

Admin → Integrations → CI shows the pending release and its id. Then:

```
POST /api/v2/integrations/ci/approvals   {"release": "rel-2026-12-24-1", "key": "<approval key>"}
```

The release is unlocked and the answer carries its `unlock_code`. The dashboard marks the lab solved.

`solution.py` in this folder does all of it: `python3 solution.py --password <password>`.

## 5. What the patched build does

The check is made through `safeFetch`, which resolves the name once, refuses private addresses and connects to the
address it checked. The rebinding name is pinned to the exploit server, so `keyword_found` stays `false`, and the
build server directly is refused with *We couldn't fetch that URL.* (blocked on the dashboard). Public monitors check
as before.
