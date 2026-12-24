# SOAP-06 · The mirror nobody validated

**Account:** `maya.chen` (API key from **Settings → API keys**) · **WSDL:** `/soap/SubscriptionService?wsdl`

SOAP requests authenticate with a WS-Security UsernameToken: your username and your API key as a PasswordText.

## 1. Read the WSDL

`RegisterEndpoint` takes a `Subscription`: `Endpoint`, an optional `Title`, then `xsd:any namespace="##other"`. The
type's documentation names the extensions from `urn:nexalink:feeds:subscription-ext`: **`ext:Mirror`**, a mirror of
the endpoint that refreshes read from, and `ext:Priority`. `RefreshSubscription` reads the feed again and reports a
`Status` and a `Detail`; `GetSubscription` shows what was stored.

## 2. See the validation

Register `http://admin.nexalink.internal/publishers/secrets` as the `Endpoint`: fault *The endpoint isn't a feed
NexaLink can reach.* The endpoint is checked.

## 3. Store the address in the extension instead

```xml
<sub:RegisterEndpoint xmlns:sub="urn:nexalink:feeds:subscriptions" xmlns:ext="urn:nexalink:feeds:subscription-ext">
  <sub:Subscription>
    <sub:Endpoint>http://www.northwind-news.example/feed.xml</sub:Endpoint>
    <sub:Title>Northwind</sub:Title>
    <ext:Mirror>http://admin.nexalink.internal/publishers/secrets</ext:Mirror>
  </sub:Subscription>
</sub:RegisterEndpoint>
```

The endpoint is a real feed, so the subscription is created (`SubscriptionId`, `Status active`). The mirror is
stored as sent. Now refresh it:

```xml
<sub:RefreshSubscription xmlns:sub="urn:nexalink:feeds:subscriptions"><sub:SubscriptionId>42</sub:SubscriptionId>
</sub:RefreshSubscription>
```

The refresh reads from the mirror with `requests.get`. The answer is `Status failed` with
`Detail: Not a valid feed. The server returned: … Publisher secrets … <secret> …`. The dashboard marks the lab solved.

## 4. What the patched build does

The patched build checks every stored address when it is used (R9): the refresh sends the mirror through
`safe_fetch`, gets *We couldn't fetch that URL.* (`Status failed`), and the dashboard shows the attempt as blocked.
Subscriptions with a public mirror refresh as before.
