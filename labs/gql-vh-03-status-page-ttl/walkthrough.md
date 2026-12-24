# GQL-VH-03 · Thirty seconds of patience

**Account:** `maya.chen` · **Endpoint:** `POST /graphql` · **Target:** the Ops Console, `admin.nexalink.internal`
(`<CORP_NET>.20`, listed by the legacy directory)

Monitors → Status pages: `subscribeStatusPage(input: {url, name})` follows a partner's status summary JSON, and the
widget refreshes every 10 seconds. `statusPageWidgets { … lastResponse error }` shows the last document, for
troubleshooting.

## 1. Map the subscription check

* `http://status.statusbeam.example/api/status.json` is followed and shows StatusBeam's components.
* An internal address is refused: *That status page address is not allowed.*
* On the **DNS** page create `sp1` (`sp1.zone.oast.test`) A `203.0.113.10` with TTL `0`, then follow
  `http://sp1.zone.oast.test/…`: *Status page hosts must publish a DNS TTL of at least 30 seconds.* A low TTL is a
  sign of rebinding, so it is refused.

## 2. Where the check isn't

The check runs once, when you subscribe. The poller fetches the stored URL every 10 seconds and resolves the name
again each time.

On the **Exploit server** page create `/components/internal` (`Content-Type: application/json`) with any status
summary, for example `{"page": {"name": "Partner Status"}, "status": {"description": "All Systems Operational"}}`.
Set the record's TTL to `30` and follow `http://sp1.zone.oast.test/components/internal`: accepted.

## 3. Change the answer

Replace the record with A `172.31.93.20`, TTL `30`. Within a poll or two, the widget's `lastResponse` is the Ops
Console's own `/components/internal` summary, with its `internal_ref`. The dashboard marks the lab solved.

`solution.py` in this folder does all of it: `python3 solution.py --password <password>`.

## 4. What the patched build does

Every poll goes through `safeFetch`, which checks the address again at every use, so the TTL rule is no longer the
defence. Once the name points inside, the poll is refused and the widget shows *We couldn't fetch that URL.*
(blocked on the dashboard). Partner status pages refresh as before.
