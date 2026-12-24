# DOC-03 · A logo that loads more

## Goal

Get the config service's branding API keys (`config.nexalink.internal/branding/api-keys`) rendered into the
workspace logo. There is no URL field: the only input is the SVG file you upload.

## Steps

1. Open http://127.0.0.1:9080 and sign in as `maya.chen` (password `NexaLink!2026`). Owners and admins can change
   the logo.
2. Go to **Settings → Workspace → Upload logo** and upload a plain SVG, for example:

   ```xml
   <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
     <rect width="64" height="64" rx="12" fill="#1f8f3a"/><circle cx="32" cy="32" r="14" fill="#fff"/>
   </svg>
   ```

   NexaLink says "Logo updated." and the **Logo sizes** card shows it at 64, 128 and 512 pixels. The export service
   renders the logo with the same browser that takes screenshots (DOC-02).
3. An SVG can hold HTML inside a `foreignObject` element, and HTML can hold an iframe. Save this as `logo.svg`:

   ```xml
   <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
     <rect width="512" height="512" rx="96" fill="#1f8f3a"/>
     <foreignObject x="0" y="0" width="512" height="512">
       <iframe xmlns="http://www.w3.org/1999/xhtml" src="http://config.nexalink.internal/branding/api-keys"
               width="512" height="512" style="border:0"></iframe>
     </foreignObject>
   </svg>
   ```

4. Upload it. The 512-pixel render in **Logo sizes** shows the config service's **Branding service API keys** page
   with the **Production** key. The academy marks the lab solved.

## Why it works

`branding.svg_logo` writes the upload to a file and opens it in Chromium as a document (`page.goto("file://…")`),
at each size. Opened as a document, an SVG behaves like a web page: its scripts run and the HTML in a
`foreignObject` is laid out, iframes included. The iframe is loaded by the export service from inside the network,
so the internal config service answers.

## In the patched build

The logo is drawn as an image, not opened as a document: it is placed in an `<img>` (as a `data:` URI) on an
offline page, where an SVG can run no scripts and load nothing. Every address the SVG names (attributes and CSS
`url()`) is also checked against the destination policy first, and the browser's traffic goes through the policy
proxy. The iframe's internal address is refused, the upload ends with "We couldn't fetch that URL.", and the academy
records the attempt as *blocked*. Plain logos render exactly as before.
