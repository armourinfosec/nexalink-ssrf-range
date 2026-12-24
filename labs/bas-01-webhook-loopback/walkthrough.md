# BAS-01 · Test delivery to localhost

## Goal

Read the hooks dispatcher's delivery signing secret. It is shown only on the dispatcher's operator console, which
listens on the hooks service's own loopback interface (`127.0.0.1:8001` and `[::1]:8001`).

## Steps

1. Open http://127.0.0.1:9080 and sign in as `maya.chen` (password `NexaLink!2026`).
2. Go to **Integrations → Webhooks** and open **CRM contact sync**.
3. In **Send a test event**, NexaLink posts a sample `link.created` event to the endpoint URL in the form and shows
   the answer. Send it once to the saved CRM endpoint: the panel shows `HTTP 200` and `{"received": true, …}`.
4. Change the endpoint URL to the hooks service's own loopback address and send the test again:

   ```
   http://127.0.0.1:8001/
   ```

   The request is made by the hooks service, so `127.0.0.1` is the hooks container itself. The **Test delivery**
   panel shows `HTTP 200` and the start of the console page, including:

   ```
   <h1>Hookshot dispatcher console</h1>
   <p>Delivery signing secret: <code>…20 characters…</code></p>
   ```

5. The academy marks the lab solved. Its evidence line names the address the hooks service connected to.

The same request with curl (copy your session cookie and CSRF token from the browser):

```
curl -s http://127.0.0.1:9080/integrations/webhooks/1/test \
  -b 'nexalink_sid=<your session>' \
  --data-urlencode 'csrf_token=<token from the page>' \
  --data-urlencode 'url=http://127.0.0.1:8001/'
```

## Why it works

The test delivery is sent with `requests.post(url, …)` and no destination check, and the answer comes back to you.
The console trusts its network position ("only localhost can reach it"), but the request comes from the server,
which *is* localhost.

## In the patched build

The test goes through `safe_fetch`. The URL's address is classified after resolution, and `127.0.0.1` (like `::1`,
private and link-local addresses) is refused before any connection is made. The panel shows only
"We couldn't fetch that URL.", and the academy records the attempt as *blocked*.
