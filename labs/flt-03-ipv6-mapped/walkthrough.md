# FLT-03 · The IPv6 door

## Goal

Read the support access token from the internal Ops Console (`admin.nexalink.internal`, `172.31.93.20`, page
`/support/tokens`) through the chat channel test, past its address check.

## Steps

1. Open http://127.0.0.1:9080 and sign in as `maya.chen` (password `NexaLink!2026`).
2. Go to **Settings → Notifications**. The **Chat channel** card has an **Incoming webhook URL** and a **Send test**
   button that posts a test message to it and shows the answer. Send the test once with the saved URL: the
   **Test message** panel shows `HTTP 200`.
3. Try the Ops Console directly:

   ```
   http://172.31.93.20/support/tokens
   http://admin.nexalink.internal/support/tokens
   ```

   Both are refused with "Chat webhooks must use a public address." There is a check: the host is looked up and
   private addresses are refused.
4. Write the same address as an IPv4-mapped IPv6 literal. `172.31.93.20` is `ac1f:5d14` in hexadecimal
   (172 = `ac`, 31 = `1f`, 93 = `5d`, 20 = `14`), so:

   ```
   http://[::ffff:ac1f:5d14]/support/tokens
   ```

   Send the test. The panel shows `HTTP 200` and the start of the Ops Console page, including
   `Support access token: <code>…20 characters…</code>`. (`http://[::ffff:172.31.93.20]/support/tokens` works too.)
5. The academy marks the lab solved. Its evidence line names the address the hooks service connected to.

## Why it works

The check takes the host as everything before the first colon, which for an IPv6 literal is just `[`, and looks it
up with `socket.gethostbyname`, an IPv4-only function. The lookup fails, the check logs a warning and lets the
message go anyway. `requests` then connects to the IPv6 literal, and an IPv4-mapped address reaches the IPv4 host it
maps. A check that fails open on errors is no check at all.

## In the patched build

The test goes through `safe_fetch`: the URL is parsed once, the host is resolved with `getaddrinfo` for both address
families, IPv4-mapped and other embedded forms are unwrapped before classification, and any lookup error refuses.
The panel shows only "We couldn't fetch that URL.", and the academy records the attempt as *blocked*.
