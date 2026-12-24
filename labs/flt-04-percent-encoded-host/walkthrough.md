# FLT-04 · A calendar on an encoded host

## Goal

Read the SFTP vault password from the imports service's console. The console listens on the imports service's own
loopback interface, port 8004.

## Steps

1. Sign in at http://127.0.0.1:9080 as `maya.chen` (password `NexaLink!2026`).
2. Go to **Data → Imports → Calendar subscription** and subscribe to the partner calendar
   `http://files.partnerdrive.example/files/team-calendar.ics`: the page lists its two events.
3. Try the console directly: `http://127.0.0.1:8004/`. The subscription is refused. So are `localhost`,
   `2130706433`, `0x7f.1`, `127.1`, `[::1]`, `[::ffff:127.0.0.1]` and names ending in `.internal`: the calendar
   check reads the host name and refuses loopback, private and numeric forms.
4. Percent-encode the digits of the address:

   ```
   http://%31%32%37.0.0.1:8004/
   ```

   The check sees `%31%32%37.0.0.1`, which is neither an IP address nor a number, so it passes. The fetcher decodes
   the host to `127.0.0.1` before it connects. The console's page is not a calendar, so the page shows the start of
   it, including:

   ```
   <h1>Imports service console</h1>
   … <code id=sftp-vault-password>…20 characters…</code>
   ```

5. The academy marks the lab solved when the vault password appears in what the subscription returned.

## Why it works

The check and the fetcher read different hosts. `urlsplit()` leaves percent-escapes in the host, and the check
classifies that string. `urllib.request` unquotes the host when it builds the request, so it connects to
`127.0.0.1`.

## In the patched build

The subscription goes through `safe_fetch(url, purpose="calendar")`. It decodes and resolves the host itself and
classifies every address it would connect to, so the decoded `127.0.0.1` is refused. The page shows only "We couldn't
fetch that URL.", and the academy records the attempt as *blocked*.
