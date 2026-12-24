# DOC-01 · Attachments in a branded PDF

## Goal

Get the finance close checklist from the internal wiki (`wiki.nexalink.internal`) into an exported PDF. The
export service renders collection PDFs with WeasyPrint, using the workspace's report branding.

## Steps

1. Open http://127.0.0.1:9080 and sign in as `maya.chen` (password `NexaLink!2026`). Maya is an owner, so she can
   change the report branding.
2. Go to **Exports** and click **Export PDF** next to **Freight market**. The export page says the file is ready;
   download it once to see a normal export: the collection as a table, with the report footer at the bottom.
3. Go to **Settings → Report branding**. The **Footer HTML** field is HTML, placed in the PDF as you write it.
   Keep the existing footer and add one line at the end:

   ```html
   <link rel="attachment" href="http://wiki.nexalink.internal/finance/close-checklist" title="close-checklist.html">
   ```

   Save. NexaLink says "Report branding saved."
4. Go back to **Exports** and export **Freight market** again. The export page now lists
   **Attachments in this PDF: close-checklist**.
5. Download the PDF and open its attachments: in most PDF viewers this is the paperclip or attachments pane, or
   from a terminal:

   ```
   pdfdetach -saveall freight-market.pdf
   ```

   The attached file is the wiki page **Month-end close checklist**, with its **close approval reference**. The
   export service fetched it while it rendered the PDF, and the academy marks the lab solved.

## Why it works

`exports.collection_pdf` places the footer HTML in the document and renders it with WeasyPrint's default URL
fetcher. That fetcher loads every stylesheet, image and attachment the markup names, from any address the export
service can reach, and WeasyPrint embeds each `<link rel="attachment">` response in the PDF as a file. The request
comes from the export service, inside the network, so the internal wiki answers it.

## In the patched build

The export renders with `safe.policy_url_fetcher()`, a WeasyPrint URL fetcher that sends every reference through
the destination policy: http and https only, the name resolved once, internal and reserved addresses refused, and
the connection pinned to the checked address. `wiki.nexalink.internal` resolves to an internal address, so the
attachment is refused before any connection, the export fails with "We couldn't fetch that URL.", and the academy
records the attempt as *blocked*. Exports without such references come out exactly as before.
