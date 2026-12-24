# BAS-02 · Schema import reaches the Ops Console

**Goal:** upgrade the *Larkspur Sandbox* workspace to Enterprise through the internal Ops Console.

## 1. Find the feature

1. Sign in to NexaLink at http://127.0.0.1:9080 as `maya.chen`.
2. Open **Integrations → Connectors → Acme CRM contacts** and the **Schema** tab.
3. *Import schema from URL* takes any URL. Import the saved one
   (`http://hooks.acmecrm.example/api/v3/schema/contacts.json`): NexaLink lists the fields it found.

## 2. Look inside the company network

Import `http://admin.nexalink.internal/`. The answer is an HTML page, not JSON, so NexaLink shows **Invalid schema**
with the first 2 KB of what came back: the Ops Console's overview. The connectors service made that request from
inside the corporate network, where the console needs no sign-in.

The overview links to the runbooks. `/workspaces` lists the workspaces and their slugs; a workspace page shows the
plan links, for example `/workspaces/larkspur-sandbox/upgrade?plan=team`.

## 3. Change the plan

Import:

```
http://admin.nexalink.internal/workspaces/larkspur-sandbox/upgrade?plan=enterprise
```

The excerpt now says *Larkspur Sandbox is now on the Enterprise plan*. The Ops Console changed the plan on a GET
from the connectors service, and the academy marks the lab solved with the console's request line as evidence.

## Why it works

`connectors.schema_import` hands `schema_url` to `fetch()` with no destination check, and the Ops Console trusts
anything that comes from the internal network and changes state on GET.

## In the patched build

The import goes through `safeFetch`: `admin.nexalink.internal` resolves to a corporate address, which the destination
policy refuses before any packet is sent. Every refused import shows the same *We couldn't fetch that URL.*, and the
academy records the attempt as *blocked*.
