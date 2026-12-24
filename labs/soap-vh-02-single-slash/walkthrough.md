# SOAP-VH-02 · One slash short

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

`solution.py` in this folder does every step: `python3 solution.py --password '<lab password>'`.

## 1. The operation

`MediaService.FetchRemote` (see `/soap/MediaService?wsdl`) downloads a remote file and returns `ContentType`, `Size`
and the file as base64 in `Content`. Authenticate with a WS-Security UsernameToken (user name, API key), as in
SOAP-04, with `SOAPAction: "urn:nexalink:media#FetchRemote"`.

## 2. The layers

* The gateway refuses bodies containing `&#`, `<![CDATA[`, `[`, `@`, `\`, `%`, `0x`, `localhost`, `169.254` or
  `internal`: no encoding tricks, no IPv6 literals, no userinfo.
* The media service reads the host with `parse_url`: IP literals go through `filter_var` (private and reserved
  ranges refused), names are refused when they are numeric, dotless or internal, and are resolved, every address
  checked and the connection pinned. `127.1`, `2130706433`, `ip.oast.test` names and rebinding names all fail.

## 3. A URL without a host, for parse_url

`parse_url('http:/127.0.0.1:8081/watermark')` returns a scheme and a path but no host, so none of the host checks
run. libcurl reads the same string as host `127.0.0.1`, port `8081`. The media console listens there:

```xml
<m:FetchRemote xmlns:m="urn:nexalink:media"><m:SourceUrl>http:/127.0.0.1:8081/watermark</m:SourceUrl></m:FetchRemote>
```

`Content` decodes to the *Watermark settings* page: **Watermark secret: <secret>**. The dashboard marks the lab
solved.

## 4. What the patched build does

`SafeFetch` parses once with one strict parser (`http:/host` is not an absolute URL there), rebuilds the request URL
from the parsed parts and pins the checked address. The fault is *We couldn't fetch that URL.* and the dashboard
shows the attempt as **blocked**.
