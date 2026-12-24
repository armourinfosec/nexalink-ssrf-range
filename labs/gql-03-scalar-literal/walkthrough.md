# GQL-03 · Literal or variable?

**Account:** `maya.chen` · **Endpoint:** `POST /graphql` (session cookie, or an API key as a Bearer token)

`testConnector(url: URL!)` checks that a connector's address answers. `URL` is a custom scalar: its checks run when
GraphQL coerces the argument.

## 1. Map the check

Send the URL as a variable:

```graphql
query Test($u: URL!) { testConnector(url: $u) { status contentType latencyMs sample } }
```

with `{"u": "http://www.northwind-news.example/"}`: `status 200`, `contentType text/html`, a sample of the page.
With `{"u": "http://127.0.0.1:8005/config"}` the request fails before anything is fetched:
*Variable "$u" got invalid value …; URL must point to a public address.* Names such as `localhost` or
`*.internal`, and private, loopback and link-local addresses are refused.

## 2. The other way in

A GraphQL scalar has two input paths: `parse_value` for variables and `parse_literal` for values written inline in
the query. Only `parse_value` checks the address. Write the URL into the query itself:

```graphql
{ testConnector(url: "http://127.0.0.1:8005/config") { status contentType sample } }
```

The connectors service fetches its own loopback console. The `sample` is the console's configuration JSON, and
`signing.signing_secret` is the connector signing secret. The dashboard marks the lab solved.

## 3. What the patched build does

Both input paths share one syntax check, and the address is checked where the connection is made: the connectors
service fetches through `safeFetch`, which resolves the name, refuses loopback, private and link-local addresses and
connects to the address it checked. The literal is refused with *We couldn't fetch that URL.*, blocked on the
dashboard. Public connector URLs test as before, as variables or literals.
