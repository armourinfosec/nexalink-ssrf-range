# BLD-01 · A keyword monitor that answers yes or no

**Goal:** recover the CI server's deploy token through the keyword check and connect the CI integration with it.

## 1. The oracle

Sign in at http://127.0.0.1:9080 as `maya.chen` and open **Monitors → Keyword monitor**. *Check keyword* fetches the
page and answers only **Keyword found** or **Keyword not found**.

Check `http://ci.nexalink.internal:8080/api/settings` with the keyword `deploy_token`: *Keyword found*. The connectors
service can read the CI server's settings; you only get one bit per request.

## 2. Read the token one character at a time

The CI server writes compact JSON, so the token appears as `"deploy_token":"<token>"`. Tokens use `a`–`z` and `2`–`7`
and are 8 characters long. Ask with a growing prefix:

```
"deploy_token":"a      → not found
"deploy_token":"b      → not found
…
"deploy_token":"k      → found
"deploy_token":"ka     → …
```

32 guesses at most per character, about 130 requests in all. Burp Intruder (or a short script that posts the form
with your session cookie and `csrf_token`) does it in a minute. `"deploy_token":"<8 characters>"` with the closing
quote confirms the end.

## 3. Use it

Open **Admin → Integrations → CI server**, paste the token and press **Connect**: *Connected to the CI server.* The CI
server recorded the connection with this reset's token after your keyword checks had read its settings, and the
academy marks the lab solved.

## In the patched build

The keyword check goes through `safeFetch`, which refuses the CI server's corporate address before connecting. A
refused page reads exactly like a missing keyword, so every guess says *Keyword not found*; the academy records
*blocked*.
