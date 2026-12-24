# GQL-INS-04 · A referrer that changes its mind

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

On a default install the exploit server is `203.0.113.10` and the Ops Console (`admin.nexalink.internal`) is
`172.31.93.20`; the architecture page gives the subnets of other runs. The board audit page is `/audit/board`, and
its `<title>` is `Board audit 2026-Q4 · <title value>`.

## 1. The analytics field

With an API key, owners can read short-link analytics:

```graphql
{ link(id: 1) { url analytics { visits referrers { url host verified title } } } }
```

Every referrer the seed holds is `verified: true`, with the title of the referring page when one was found. Viewers and members get *Only
workspace owners can see link analytics.* Link 1 has the short link `/l/98q6qt` (on its page).

## 2. How a referrer gets there

A visit to `/l/98q6qt` with a `Referer` from a new site adds a referrer. When it arrives, the host is resolved and
marked `verified` only if every address is public. The title is fetched later: the first time an owner reads the
analytics. Between the two, the name is resolved twice.

## 3. Arrive as a public site, be read as the Ops Console

1. On the dashboard's **DNS** page create `news-1.zone.oast.test`, type `A`, value `203.0.113.10` (the exploit
   server), TTL 0.
2. Visit the short link with that host as the referrer, on the path you want fetched later:

   ```
   curl -s -o /dev/null -H 'Referer: http://news-1.zone.oast.test/audit/board' http://127.0.0.1:9080/l/98q6qt
   ```

   The host resolves to a public address, so the referrer is stored as verified. Do **not** read the analytics yet:
   that would fetch the title now, from the exploit server.
3. Change the record: `news-1.zone.oast.test`, type `A`, value `172.31.93.20`, TTL 0 (it replaces the old one).
4. Read the analytics (step 1's query). The new referrer is verified and has no title yet, so the previews service
   fetches `http://news-1.zone.oast.test/audit/board` now. The name resolves to the Ops Console, which serves the
   board audit page for any host name, and the referrer's title is `Board audit 2026-Q4 · <title value>`. The
   dashboard marks the lab solved.

`solution.py` in this folder runs these steps:

```
python3 solution.py --app http://127.0.0.1:9080 --academy http://127.0.0.1:9090 --user maya.chen --password '<password>'
```

## 4. What the patched build does

The patched build never resolves or fetches a URL taken from a visitor's header (R9). The visit is recorded and
the referrer listed, unverified, and its title comes only from a link a member saved to the same page. The
verification job is refused (the dashboard counts it as blocked), and no title fetch ever happens; even if it did,
the fetch would resolve, check and pin the address at that moment (R4).
