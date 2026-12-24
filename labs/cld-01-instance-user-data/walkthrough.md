# CLD-01 · Instance user data in a preview

**Account:** `maya.chen` (Larkspur Logistics, Owner) · **App:** http://127.0.0.1:9080 · **Dashboard:** http://127.0.0.1:9090

## 1. See the feature work

1. Sign in to NexaLink as `maya.chen` and open **Links → Add link** (`/links/new`).
2. Save `http://www.northwind-news.example/articles/freight-outlook-2027`. The link page shows a card with the
   article's title, site name and description: the previews service fetched the page for you.

## 2. Point the preview at the metadata service

The previews service runs on a cloud instance. Its metadata service listens on the link-local address
`169.254.169.254` and answers version 1 requests (no session token).

1. Add a link with the address `http://169.254.169.254/latest/meta-data/`. The card's description lists the
   metadata tree (`ami-id`, `hostname`, `iam/`, `instance-id`, ...).
2. Add a link with the address `http://169.254.169.254/latest/user-data`. User data is not HTML, so the card shows
   the first 300 characters of the body: a cloud-config file that ends with
   `registration_token = <token>`.

Equivalent request (session cookie and CSRF token from the form):

```
POST /links
url=http://169.254.169.254/latest/user-data&collection_id=&notes=&csrf_token=<token>
```

The dashboard marks the lab solved as soon as the previews job returns the token.

## 3. What the patched build does

Switch the lab to the patched build on the dashboard and repeat step 2. The link is saved without a preview and the
page says *We couldn't build a preview for that address.* `safe_fetch` resolved `169.254.169.254`, found a
link-local address and refused it before any packet left the service; the dashboard shows the attempt as
**blocked**. Ordinary links still get their cards.
