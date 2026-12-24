# REST-08 · A source object

## Goal

Raise Larkspur's import row quota (`nexalink.quota.larkspur.imports` in the internal Redis cache) above the plan's
1,000 rows.

## Steps

1. Sign in at http://127.0.0.1:9080 as `maya.chen` (password `NexaLink!2026`) and create an API key on
   **Settings → API keys**. **Data → Imports → Plan limits** shows *Rows per import: 1,000*.
2. The API reference documents `POST /api/v2/sync-sources` with `source` as a URL string or as an object
   `{"url": …, "headers": …}`. Add a partner source as a string:

   ```
   curl -s -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"name": "Partner contacts", "source": "http://files.partnerdrive.example/files/contacts.csv"}' \
     http://127.0.0.1:9080/api/v2/sync-sources
   ```

   The answer (201) includes a `preview` of the first 512 bytes.
3. A string source with another scheme, such as `dict://cache.nexalink.internal:6379/INFO`, is refused with
   `invalid_source`: only http and https.
4. Send the same URL in the object form:

   ```
   -d '{"name": "Partner quotas", "source": {"url": "dict://cache.nexalink.internal:6379/SET:nexalink.quota.larkspur.imports:5000"}}'
   ```

   The answer is 201. libcurl's `dict://` sends `SET nexalink.quota.larkspur.imports 5000` to Redis, and the preview
   shows `+OK`.
5. **Plan limits** now shows *Rows per import: 5,000*. The academy marks the lab solved when the cache saw the SET
   from the imports service.

## Why it works

The scheme check runs only when `source` is a string. The object form was added later, and its `url` goes straight
to the imports service, which previews it with libcurl's default protocol list (dict, gopher, file, ftp …).

## In the patched build

The imports service fetches every source with `safe_fetch`, whatever form the API received it in: only http and
https, and only partner addresses. The object form is refused with `source_refused`, "We couldn't fetch that URL.",
and the academy records the attempt as *blocked*.
