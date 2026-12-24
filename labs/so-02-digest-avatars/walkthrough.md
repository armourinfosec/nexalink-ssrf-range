# SO-02 · Avatars inlined into the digest

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Sign in as `maya.chen` and open **Admin → Members** (`/admin/members`).
2. Import this CSV with **Import members → Import CSV**:

   ```
   name,email,role,avatar_url
   Ruth Ellery,ruth.ellery@larkspur-logistics.example,member,http://cdn.brightpixel.example/img/ruth-ellery.png
   ```

   The page says *Imported 1 member.* and lists Ruth under *Imported from CSV*. Nothing was fetched yet.
3. Open **Admin → Weekly digest** (`/admin/digest`) and choose **Weekly digest preview**. The e-mail lists Ruth with
   her avatar; in the page source the picture is `data:image/png;base64,…`: the media service downloaded it and
   inlined it.

## 2. Store an internal address

The digest builder fetches with `file_get_contents` and only checks that the value starts with `http`. Remove the
imported members (button under the list) and import:

```
name,email,role,avatar_url
Ruth Ellery,ruth.ellery@larkspur-logistics.example,member,http://admin.nexalink.internal/digest/settings
```

## 3. Build the digest

Choose **Weekly digest preview** again. Ruth's avatar is now `data:text/html;base64,…`. Copy the base64 part from the
page source and decode it:

```
echo '<base64>' | base64 -d
```

It is the Ops Console's *Digest settings* page, with the row **Signing key**. The dashboard marks the lab solved
when the preview job returns the page.

## 4. What the patched build does

The import still stores the address, but the preview ends with *The preview could not be built: We couldn't fetch
that URL.* The patched digest builder checks every stored URL at the moment it uses it (R9) through `SafeFetch`
(image types only) and never passes a URL to `file_get_contents`. The dashboard shows the attempt as **blocked**;
CDN avatars are still inlined.
