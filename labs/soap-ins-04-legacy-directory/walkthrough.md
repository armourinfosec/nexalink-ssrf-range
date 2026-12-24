# SOAP-INS-04 · The directory's blind spot

**Account:** `maya.chen` (owner; API key from **Settings → API keys**) · **WSDL:** `/soap/LegacyDirectoryService?wsdl`

SOAP requests authenticate with a WS-Security UsernameToken: your username and your API key as a PasswordText.

## 1. Find the service

Admin → Integration health lists `LegacyDirectoryService` under *Legacy endpoints*. Its WSDL documentation names the
office network (`172.31.93.0/24`) and a pending entry: the finance backoffice host, with board pack exports on an
11000-range port, `GET /exports/run?board=<quarter>` (for example `2026-q4`).

## 2. What the directory knows

`ListEntries` returns the Ops Console (.20), the shared corporate host (.30), metadata (.40), storage (.50), cache
(.60) and the workers (.101-.107). The backoffice host is not there.

## 3. Read the faults

`LookupEndpoint` connects to an endpoint and answers `Status OK` or a fault naming the failure:

* `Client.Unreachable`: no host at that address (after about three seconds);
* `Client.ConnectionRefused`: a host is there, the port is closed;
* `Server.Timeout`, `Server.InvalidResponse`: a host answered, but not with HTTP in time.

Repeat `<d:Endpoint>` (up to 32) to check several at once; each `Result` carries its status.

## 4. Sweep, then scan

Look up `http://172.31.93.<n>/` for every `n` from 1 to 254, 32 per call. Every address that is not
`Client.Unreachable` is present. Compare with the directory: one present address is not listed, `172.31.93.187`.
Then look up `http://172.31.93.187:<port>/` for 11000-11999: one port answers `OK`.

## 5. Run the export

```xml
<d:LookupEndpoint xmlns:d="urn:nexalink:directory">
  <d:Endpoint>http://172.31.93.187:<port>/exports/run?board=2026-q4</d:Endpoint>
</d:LookupEndpoint>
```

answers `Status OK`, and the backoffice runs the board pack export. The dashboard marks the lab solved.

`solution.py` in this folder does all of it: `python3 solution.py --password <password>`.

## 6. What the patched build does

Every lookup goes through `safeFetch` in the connectors service, which refuses private and reserved addresses
before connecting. An office-network endpoint faults with `Server` *We couldn't fetch that URL.* for every address
alike, so the faults no longer tell present from absent (blocked on the dashboard). Public endpoints still look up
`OK`.
