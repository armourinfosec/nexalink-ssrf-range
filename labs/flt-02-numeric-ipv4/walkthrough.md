# FLT-02 · Integer, octal and hex addresses

**Goal:** read the connectors instance's user data (its fleet registration token) through *Test connection*.

## 1. The check

Sign in at http://127.0.0.1:9080 as `maya.chen` and open **Integrations → Connectors → Acme CRM contacts**.
*Test connection* calls the base URL and shows the status, the content type and the start of the answer.

Try `http://169.254.169.254/latest/user-data`: *Connectors cannot call private network addresses.* Try
`http://admin.nexalink.internal/`: *Connectors cannot call internal host names.* The check recognises an address
only when it is written as four dotted numbers.

## 2. Spell the address differently

169.254.169.254 is the 32-bit number `169×2²⁴ + 254×2¹⁶ + 169×2⁸ + 254 = 2852039166`. Test:

```
http://2852039166/latest/user-data
```

The check reads the host with the legacy `url.parse()`, sees `2852039166`, which is not four dotted numbers and not a
single-label name, and lets it through. `http.get()` parses the same string with WHATWG URL and connects to
169.254.169.254. The answer is the instance's cloud-config, with `registration_token = …`, and the academy marks the
lab solved.

The other spellings work too: `http://0xa9fea9fe/`, `http://0251.0376.0251.0376/` (octal),
`http://169.254.43518/` (two numbers after the first two parts).

## In the patched build

The test goes through `safeFetch`. Its strict parser, cross-checked against WHATWG URL, refuses non-canonical IPv4
literals, and every resolved address is classified, so each spelling ends in *We couldn't fetch that URL.* and the
academy records *blocked*.
