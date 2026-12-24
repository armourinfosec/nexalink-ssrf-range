# REST-04 · The XML branch

## Goal

Read the legacy SFTP settings from the internal config service (`config.nexalink.internal`, `172.31.93.30`,
port 80, page `/legacy/sftp`).

## Steps

1. Sign in at http://127.0.0.1:9080 as `maya.chen` (password `NexaLink!2026`). Create an API key on
   **Settings → API keys** and open the API reference from **Developers**.
2. `POST /api/v2/imports` takes a JSON body `{"name", "format", "source"}`. A JSON import of an internal address is
   refused (`source_refused`). The JSON branch uses the product's checked fetch.
3. Send the body as plain text to see what else the endpoint accepts:

   ```
   curl -s -H "Authorization: Bearer $KEY" -H "Content-Type: text/plain" --data 'x' \
     http://127.0.0.1:9080/api/v2/imports
   ```

   The 415 answer says the 1.x importer's `application/xml` bodies are still accepted.
4. Send the same import as XML:

   ```
   curl -s -H "Authorization: Bearer $KEY" -H "Content-Type: application/xml" \
     --data '<import><name>Legacy</name><format></format><source>http://172.31.93.30/legacy/sftp</source></import>' \
     http://127.0.0.1:9080/api/v2/imports
   ```

   It is refused as well, but by a different validator. This one refuses `localhost`, names ending in `.internal`,
   dotless names (so `2886729054` too) and private addresses written as four decimal numbers.
5. Write the same address in another numeric form that libcurl understands, for example hexadecimal:

   ```
   <source>http://0xac.0x1f.0x5d.0x1e/legacy/sftp</source>
   ```

   (`0254.037.0135.036` in octal, or `172.31.23838`, work too.) The page is HTML, not CSV or JSON, so the answer is
   `422 unreadable_source`, and `error.detail.excerpt` holds the start of the config page with the legacy SFTP
   settings in `<code>` elements.
6. The academy marks the lab solved when the SFTP settings appear in what the import returned.

## Why it works

The XML branch kept the 1.x validator. It recognises a private address only when it is written as a dotted decimal
quad. libcurl, like the C library's `inet_aton`, also reads hexadecimal, octal and shortened forms, so it connects
to `172.31.93.30`.

## In the patched build

The XML branch hands the URL to the imports service, which fetches it with `safe_fetch`. That parses every numeric
form, resolves names, and classifies the address it would connect to, so `172.31.93.30` is refused however it is
written. The answer is `422 source_refused` with "We couldn't fetch that URL.", and the academy records the attempt
as *blocked*.
