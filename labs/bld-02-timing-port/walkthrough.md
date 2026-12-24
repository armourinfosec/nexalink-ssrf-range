# BLD-02 · Count the seconds

## Goal

Find the port NexaLink's internal metrics agent listens on (somewhere from 9100 to 9199 on
`metrics.nexalink.internal`, chosen again at every reset) and connect it in **Admin → Integrations**, which allows
only three attempts.

## Steps

1. Open http://127.0.0.1:9080 and sign in as `maya.chen` (password `NexaLink!2026`).
2. Go to **Admin → Integrations**. The **Metrics agent** card asks for an **Agent port** and has **Connect**, with
   "3 connection attempts left today". Guessing 100 ports with three attempts will not work.
3. Go to **Integrations → Webhooks**, open **CRM contact sync** and find **Verify endpoint**. NexaLink sends a
   challenge to the endpoint URL and waits for it to come back. It shows only "Verified." or
   "Verification failed.", never the answer.
4. Verify a closed port and time it:

   ```
   http://metrics.nexalink.internal:9100/
   ```

   "Verification failed." comes back at once (the connection is refused). Now time the verification of every port.
   With curl (copy your session cookie and CSRF token from the browser):

   ```
   for p in $(seq 9100 9199); do
     printf '%s ' "$p"
     curl -s -o /dev/null -w '%{time_total}\n' http://127.0.0.1:9080/integrations/webhooks/1/verify \
       -b 'nexalink_sid=<your session>' --data-urlencode 'csrf_token=<token from the page>' \
       --data-urlencode "url=http://metrics.nexalink.internal:$p/"
   done
   ```

   Every port answers in a fraction of a second except one, which takes about 2.5 seconds: the metrics agent is
   slow to answer. Verify that port again to be sure it is not noise.
5. Back in **Admin → Integrations**, enter that port in **Agent port** and **Connect**. The page shows
   "Metrics agent connected on port …", and the academy marks the lab solved.

## Why it works

The verification shows nothing about the answer, but it returns only when the round trip has ended. A closed port
refuses the connection at once, an open port holds it while the service answers, so the time it takes tells you
whether something listens there. This is a blind SSRF with a timing oracle: the server's own requests become a port
scanner for the internal network.

## In the patched build

Verification goes through `safe_fetch`, which refuses internal names before connecting, and the verdict always comes
after the same fixed time (five seconds), whatever happened. Every port takes the same time, so there is nothing to
measure. The academy records the verifications as *blocked*.
