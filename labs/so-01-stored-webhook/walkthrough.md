# SO-01 · Checked once, delivered later

## Goal

Read the Ops Console's emergency access code (`admin.nexalink.internal`, `172.31.93.20`, page
`/security/backup-codes`) through a webhook delivery. New webhooks are checked when they are saved.

## Steps

1. Open http://127.0.0.1:9080 and sign in as `maya.chen` (password `NexaLink!2026`).
2. Go to **Integrations → Webhooks → New webhook** and try to save one with the Ops Console as its endpoint:

   ```
   http://admin.nexalink.internal/security/backup-codes
   ```

   It is refused: "NexaLink can't send events to that address. Use a public http or https endpoint." The check
   resolves the name and classifies the address when you save.
3. In the academy (http://127.0.0.1:9090), open **DNS** and create a record of your own under `zone.oast.test`:
   name `ops-sync`, type `A`, value `203.0.113.10` (the exploit server, an address on the internet), TTL `0`.
4. Back in NexaLink, save a new webhook with the endpoint

   ```
   http://ops-sync.zone.oast.test/security/backup-codes
   ```

   The check resolves the name to `203.0.113.10` and accepts it. The webhook is saved.
5. In the academy's **DNS** page, change the record: same name, type `A`, value `172.31.93.20`, TTL `0`. The stored
   URL has not changed, but its name now points at the Ops Console.
6. Open the webhook's **Deliveries** tab and **Send ping** (any subscribed event, such as editing a link, sends a
   delivery too). The delivery page shows the request, the status and the first 1 KB of the answer:
   `HTTP 200` and the Ops Console page with `emergency access code: <code>…20 characters…</code>`.
7. The academy marks the lab solved. Its evidence line names the address the hooks service connected to.

## Why it works

The endpoint was checked once, when it was saved, and then trusted. Each delivery happens later, and `requests`
resolves the stored name again at that moment. Whoever controls the name's DNS answers what the check sees and what
the delivery connects to, at different times. Data that was validated when it was stored is used later in a
second-order request, after the facts the check relied on have changed.

## In the patched build

Every delivery goes through `safe_fetch` (rule R9: check at every use): the stored name is resolved, classified and
the connection pinned to that address for this delivery. The repointed name now resolves to `172.31.93.20`, which is
refused. The delivery shows only "We couldn't fetch that URL.", and the academy records it as *blocked*.
