# RED-02 · Checked once, followed everywhere

**Goal:** read the OAuth client secrets list from `config.nexalink.internal/oauth-clients` through a redirect.

## 1. The feature and its check

Sign in at http://127.0.0.1:9080 as `maya.chen` and open **Integrations → Connectors → Partner SSO → Auth**.
*Discover provider* reads `<issuer>/.well-known/openid-configuration`. With `http://id.partner-sso.example` it fills
in the endpoints.

Try `http://config.nexalink.internal`: *We couldn't fetch that URL.* The first URL is checked properly.

## 2. Answer with a redirect

Open the academy's **Exploit server** (http://127.0.0.1:9090) and save a file:

* Path: `/myissuer/.well-known/openid-configuration`
* Status: `302`
* Headers: `Location: http://config.nexalink.internal/oauth-clients`

## 3. Discover your provider

Back in NexaLink, discover `http://exploit.oast.test/myissuer`. The issuer is a public address, so the check passes;
`fetch()` then follows the 302 by itself. The answer is JSON but not provider metadata, so NexaLink shows
**Not valid provider metadata** with the start of the document: the client registrations, with the `nexalink-web`
client secret. The academy marks the lab solved.

## In the patched build

Discovery uses `safeFetch`, which follows redirects itself and checks every `Location` like the first URL (R6). The
hop to `config.nexalink.internal` is refused, the page shows *We couldn't fetch that URL.* and the academy records
*blocked*.
