# SCH-02 · Gopher to the cache

## Goal

Turn on Larkspur's retention override, the feature flag `nexalink.flags.larkspur.retention_override` in the
internal Redis cache (`cache.nexalink.internal:6379`).

## Steps

1. Sign in at http://127.0.0.1:9080 as `maya.chen` (password `NexaLink!2026`).
2. Go to **Data → Sync**. **Add a remote source** previews the source before it saves it. Add
   `http://files.partnerdrive.example/files/contacts.csv`: the saved source shows the first 512 bytes. The
   **Retention** card on the Data sync page says synced records are kept for 90 days.
3. A `file://` source is refused. That is the only scheme the preview blocks.
4. Redis reads commands line by line, and a `gopher://` URL sends its path as raw bytes. Add this source:

   ```
   gopher://cache.nexalink.internal:6379/_SET%20nexalink.flags.larkspur.retention_override%201%0D%0AQUIT%0D%0A
   ```

   The `_` is gopher's item type and is not sent. `%0D%0A` ends each command. The preview shows Redis's answers,
   `+OK` twice.
5. Reload **Data → Sync**: the Retention card now says records are kept until you delete them. The academy marks
   the lab solved when the cache saw the SET from the imports service.

## Why it works

The preview refuses `file:` and passes everything else to libcurl, which speaks gopher, dict, ftp and more. Gopher
writes the decoded path to the TCP connection, so any line-based protocol (Redis here) receives your commands.

## In the patched build

The preview goes through `safe_fetch`: only `http` and `https`, and only partner addresses. The gopher URL is
refused before a connection is made. The page says "We couldn't fetch that URL.", and the academy records the
attempt as *blocked*.
