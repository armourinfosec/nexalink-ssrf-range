# FLT-05 · A name that points inside

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Sign in as `maya.chen` and open **Settings → Profile** (`/settings/profile`).
2. Under *Avatar*, enter `http://cdn.brightpixel.example/img/maya-chen.png` in **Avatar from URL** and choose
   **Use this image**. The page says *Avatar updated.* and shows the new picture.
3. Enter `http://cdn.brightpixel.example/` instead. The page says
   *Unsupported image (text/plain, 21 bytes): Brightpixel CDN edge*: when the file is not an image, the media service
   quotes the start of it (up to 1,024 characters).

## 2. Find what the check looks at

1. `http://172.31.93.30/smtp` → *Images from private or reserved addresses are not allowed.*
2. `http://config.nexalink.internal/smtp` → *Images from internal hosts are not allowed.*
3. `http://localhost/` → the same: a name without a dot is refused too.

IP literals are checked with `filter_var(..., FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)`. Names are only
checked by their spelling, and curl resolves them afterwards.

## 3. A public-looking name for an internal address

Names under `ip.oast.test` resolve to the address written in them with dashes. The config service is
`172.31.93.30`, so:

```
POST /settings/profile/avatar-url
avatar_url=http://config.172-31-93-30.ip.oast.test/smtp&csrf_token=<token>
```

The name has dots and does not end in `.internal`, so it passes; curl connects to `172.31.93.30`. The page shows
*Unsupported image (text/html, … bytes): …* followed by the start of the SMTP settings page, including the row
**Password**. The dashboard marks the lab solved as soon as the media job returns the password.

You can also make your own name on the dashboard's **DNS** page (`/dns`): an `A` record for
`<label>.zone.oast.test` with the value `172.31.93.30` works the same way.

## 4. What the patched build does

Switch the lab to the patched build on the dashboard and repeat step 3. The page says *We couldn't fetch that URL.*
`SafeFetch` resolved the name itself, found `172.31.93.30` (a private address) and refused it before curl was
called; connections are pinned to the checked address (`CURLOPT_RESOLVE`, `CURLOPT_PREREQFUNCTION`), and errors no
longer quote anything. The dashboard shows the attempt as **blocked**. Images from the CDN still work.
