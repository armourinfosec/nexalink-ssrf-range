# FLT-06 · The part before the @

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Sign in as `maya.chen` and open **Settings → Workspace** (`/settings/workspace`).
2. Under *Logo*, enter `http://cdn.brightpixel.example/img/larkspur-logo.png` in **Logo from CDN** and choose
   **Use this logo**. The page says *Logo updated.*
3. `http://www.northwind-news.example/logo.png` → *Logos must come from the Brightpixel CDN
   (http://cdn.brightpixel.example/…).*

## 2. Read the rule as a string

The check is `str_starts_with($url, 'http://cdn.brightpixel.example')`. Two kinds of URL start with that text and
go somewhere else:

* `http://cdn.brightpixel.example@127.0.0.1:8081/cdn`: everything between `//` and `@` is a user name, so the host
  is `127.0.0.1` and the port `8081`.
* `http://cdn.brightpixel.example.127-0-0-1.ip.oast.test:8081/cdn`: the allowed name is only the first labels of a
  longer name that resolves to `127.0.0.1`.

## 3. Read the media console

The media service has a console on its own loopback interface, port 8081 (`/cdn`, `/watermark`, `/status`).

```
POST /settings/workspace/logo-url
logo_url=http://cdn.brightpixel.example@127.0.0.1:8081/cdn&csrf_token=<token>
```

The page shows *Unsupported image (text/html, … bytes): …CDN signing… Image CDN signing key: <key>…*. The dashboard
marks the lab solved.

## 4. What the patched build does

In the patched build both URLs end with *We couldn't fetch that URL.* `SafeFetch` parses the URL once, refuses
userinfo, compares the parsed host with `cdn.brightpixel.example`, and only then resolves, classifies and pins the
address (loopback is refused, and so is port 8081). The dashboard shows the attempt as **blocked**; logos from the
CDN still work.
