# REST-01 · The share sheet's raw preview

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. Get an API key and read the document

1. Sign in as `maya.chen`, open **Settings → API keys** and create a key. It is shown once.
2. `GET /api/v2/openapi.json` lists `POST /api/v2/previews` (*Build a link preview card*). Try it:

```
curl -s -H 'Authorization: Bearer <key>' -H 'Content-Type: application/json' \
  -d '{"url":"http://admin.nexalink.internal/status"}' http://127.0.0.1:9080/api/v2/previews
```

The answer is `422` with *We couldn't fetch that URL.*: the documented endpoint follows the destination policy.

## 2. Find the endpoint the document leaves out

Open `/static/js/share-sheet.js` (loaded on every link page). Besides `/api/v2/previews` it calls
`POST /api/v2/previews/raw` with `{"url": ...}`, which is not in the OpenAPI document.

## 3. Use it

```
curl -s -H 'Authorization: Bearer <key>' -H 'Content-Type: application/json' \
  -d '{"url":"http://admin.nexalink.internal/status"}' http://127.0.0.1:9080/api/v2/previews/raw
```

The answer holds `status`, `content_type` and the raw `body` of the Ops Console's *Platform status* page. Its
`api-gateway` row reads `key <code><key></code>`. The dashboard marks the lab solved.

## 4. What the patched build does

The raw endpoint still exists and still answers for public pages, but it now fetches through `safe_fetch`:
`admin.nexalink.internal` resolves to a private address and the request is refused with the same
*We couldn't fetch that URL.* as the documented endpoint. The dashboard shows the attempt as blocked.
