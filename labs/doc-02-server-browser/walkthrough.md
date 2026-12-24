# DOC-02 · A browser on the server

## Goal

Make a screenshot show the on-call runbook from the internal wiki (`wiki.nexalink.internal`). Screenshots are
taken by a headless Chromium in the export service.

## Steps

1. Open http://127.0.0.1:9080 and sign in as `maya.chen` (password `NexaLink!2026`).
2. Go to **Exports → Capture screenshot** and capture a public page, for example
   `http://www.northwind-news.example/articles/port-congestion-eases`. The export page shows the PNG.
3. Try the wiki directly: `http://wiki.nexalink.internal/runbooks/on-call`. NexaLink refuses it with
   "We couldn't fetch that URL.": the address you enter is checked before the browser opens it.
4. Open the training dashboard at http://127.0.0.1:9090 → **Exploit server** and publish a page, for example at
   path `/dock.html` with header `Content-Type: text/html; charset=utf-8` and this body:

   ```html
   <!doctype html><html><head><title>Dock schedule</title></head>
   <body style="margin:0;font-family:sans-serif"><h1>Dock schedule</h1>
   <iframe src="http://wiki.nexalink.internal/runbooks/on-call" style="width:1200px;height:900px;border:0"></iframe>
   </body></html>
   ```

5. Back in NexaLink, capture `http://exploit.oast.test/dock.html`. That address is on the internet, so it passes
   the check. The browser then loads the frame the page asks for, and the screenshot shows the on-call runbook with
   its **pager escalation code**. The academy marks the lab solved.

## Why it works

`exports.screenshot` checks only the address you typed. After that, Chromium does what the page tells it to do:
it loads frames, images, scripts and redirects from any address the export service can reach. A page you control
can therefore point the server's browser at internal pages, and the screenshot (and the page text the service
keeps for search) shows what came back.

## In the patched build

Every request the browser makes goes through a per-job policy proxy (`PolicyProxy`, with
`--proxy-bypass-list=<-loopback>` so loopback goes through it too). The proxy applies the destination policy to
each navigation, frame and subresource. The frame request for `wiki.nexalink.internal` is refused, the capture ends
with "We couldn't fetch that URL.", and the academy records the attempt as *blocked*. Public pages are captured as
before.
