# GQL-06 · Settings in a JSON scalar

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. Look at the schema

1. Create an API key on **Settings → API keys**; send GraphQL to `POST /graphql` with `Authorization: Bearer KEY`.
2. Introspect the schema (`{ __schema { mutationType { fields { name args { name type { name ofType { name } } } } } } }`).
   Two mutations change workspace settings:
   * `updateWorkspaceSettings(input: MediaWorkspaceSettingsInput!)`: typed; `iconUrl` must be on the Brightpixel CDN.
   * `importWorkspaceSettings(settings: JSON!)`: applies a settings export given as a `JSON` scalar.
3. `Workspace` has `iconUrl` and `iconPng` (*the workspace icon as a data: URI, drawn by the media service*).

```graphql
mutation { updateWorkspaceSettings(input: {iconUrl: "http://admin.nexalink.internal/"}) { imported } }
```

→ *iconUrl must be an image on the Brightpixel CDN (http://cdn.brightpixel.example/…).*

## 2. Store the URL through the JSON scalar

A JSON scalar is opaque to GraphQL validation:

```graphql
mutation Import($s: JSON!) { importWorkspaceSettings(settings: $s) { imported } }
```

with variables `{"s": {"iconUrl": "http://admin.nexalink.internal/members/export-key"}}` → `{"imported": ["iconUrl"]}`.

## 3. Let the resolver fetch it

```graphql
{ workspace { iconUrl iconPng } }
```

`iconPng` is `data:text/html;base64,…`. Decode the part after the comma: it is the Ops Console's *Member export*
page with **Member export key: <key>**. The dashboard marks the lab solved.

## 4. What the patched build does

The mutation still stores the value, but `iconPng` returns the error *We couldn't fetch that URL.*: the resolver's
media operation checks the stored URL when it is used (R9) through `SafeFetch`, image types only. The dashboard shows
the attempt as **blocked**; icons on the CDN still draw.
