# SCH-01 · CSV from a file

## Goal

Read the FTP password the importer uses for partner pick-ups. It is in a configuration file on the imports server.

## Steps

1. Sign in at http://127.0.0.1:9080 as `maya.chen` (password `NexaLink!2026`).
2. Go to **Data → Imports → CSV from URL** and preview `http://files.partnerdrive.example/files/contacts.csv`. The
   card says the importer takes HTTP(S) or FTP. The address check runs only on URLs with a host name.
3. Preview a URL that has no host:

   ```
   file:///proc/self/environ
   ```

   The process environment isn't a text CSV file, so the page shows its start. One line names the importer's
   configuration file:

   ```
   IMPORTER_CONFIG=/run/nexalink/importer.env
   ```

4. Preview that file:

   ```
   file:///run/nexalink/importer.env
   ```

   It reads as a one-column CSV. The table shows `FTP_HOST=…`, `FTP_USER=nexalink-import` and `FTP_PASSWORD=…`.
5. The academy marks the lab solved when the FTP password appears in what the preview returned.

## Why it works

The importer passes the URL to `urllib.request`, which also opens `file:` URLs. The address check looks only at the
host, and a `file:///` URL has none, so nothing stops it.

## In the patched build

The preview goes through `safe_fetch(url, purpose="csv")`, which accepts only `http` and `https`. `file:` (and
`ftp:`) is refused before anything is opened. The page shows only "We couldn't fetch that URL.", and the academy
records the attempt as *blocked*.
