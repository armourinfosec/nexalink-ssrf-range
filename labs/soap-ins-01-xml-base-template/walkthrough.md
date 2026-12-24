# SOAP-INS-01 · The base the checker ignored

## Goal

Read the board minutes page of the internal wiki (`http://wiki.nexalink.internal/board/minutes`) in a PDF that
DocumentService renders for you. Two operations that no page uses are the way in: one stores a partner template,
the other renders it later.

## Steps

1. Sign in at http://127.0.0.1:9080 as `maya.chen` (password `NexaLink!2026`) and create an API key on
   **Settings → API keys**. SOAP calls authenticate with a WS-Security `UsernameToken`: your user name and the key
   as a `PasswordText` password.
2. Read the WSDL, http://127.0.0.1:9080/soap/DocumentService?wsdl. Besides `RenderDocument` it has
   `StoreTemplate(Name, Origin, Template)` and `RenderStored(TemplateId, Title, Field*)`. The documentation says a
   partner template's every `href` and `src` must point to its origin (`http://files.partnerdrive.example` or
   `http://cdn.brightpixel.example`), relative references resolved against it, and that `xop:Include` elements pull
   partner content in.
3. Try an absolute internal reference (the `Template` element holds the template as escaped text):

   ```xml
   <doc xmlns="urn:nexalink:document" xmlns:xop="http://www.w3.org/2004/08/xop/include">
     <xop:Include href="http://wiki.nexalink.internal/board/minutes"/>
   </doc>
   ```

   StoreTemplate answers with a fault: the template references an address that is not on the origin.
4. XML Base lets any element change the base URI that relative references inside it resolve against. The checker
   resolves relative references against the origin and ignores `xml:base`. Store this one, with Origin
   `http://files.partnerdrive.example`:

   ```xml
   <doc xmlns="urn:nexalink:document" xmlns:xop="http://www.w3.org/2004/08/xop/include">
     <h2>Welcome, {{partner}}</h2>
     <section xml:base="http://wiki.nexalink.internal/"><xop:Include href="board/minutes"/></section>
   </doc>
   ```

   The answer gives a `TemplateId`, with one reference checked.
5. Render it: `RenderStored` with that `TemplateId` and `<Field name="partner">PartnerDrive</Field>`. The answer's
   `Document` is the PDF in base64. Decode and open it: below the greeting it shows the board minutes, with the
   **minute book reference**, and the academy marks the lab solved.

## Why it works

The check and the use disagree on what a relative reference means. StoreTemplate resolves `board/minutes` against
the partner origin (allowed); RenderStored resolves it the XML Base way, against the nearest `xml:base`, and fetches
`http://wiki.nexalink.internal/board/minutes` with `requests`. A value checked once and used later, by different
code, is a second-order bug.

## In the patched build

XOP references are MIME parts of the same message (`cid:`) and nothing else, and RenderStored checks every
reference again when it renders. The stored template is refused at render time with "An xop:Include must reference
a MIME part of this message (cid:)." and the academy records the attempt as *blocked*.
