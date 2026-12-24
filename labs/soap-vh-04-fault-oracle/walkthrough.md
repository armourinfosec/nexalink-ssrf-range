# SOAP-VH-04 · The fault string changes

## Goal

Find the treasury service's port on the unlisted host (between 9000 and 9199, new at every reset) and make
NexaLink's importer reach it with `ImportService.Import`.

## Steps

1. Sign in at http://127.0.0.1:9080 as `maya.chen` (password `NexaLink!2026`) and create an API key on
   **Settings → API keys**. **Developers** links the WSDL: http://127.0.0.1:9080/soap/ImportService?wsdl.
   `ValidateSource` and `Import` take one `<Url>`.
2. Both operations accept only a WS-Security UsernameToken with **PasswordDigest**: a new random Nonce and a current
   Created time on every request, and `Password = Base64(SHA-1(nonce bytes + created + API key))`. Send no session
   cookie. A PasswordText token, a reused nonce or an old Created time is a Client fault.

   ```xml
   <soap:Header><wsse:Security …><wsse:UsernameToken>
     <wsse:Username>maya.chen</wsse:Username>
     <wsse:Password Type="…#PasswordDigest">BASE64-DIGEST</wsse:Password>
     <wsse:Nonce EncodingType="…#Base64Binary">BASE64-NONCE</wsse:Nonce>
     <wsu:Created>2026-12-24T10:00:00Z</wsu:Created>
   </wsse:UsernameToken></wsse:Security></soap:Header>
   <soap:Body><i:ValidateSource xmlns:i="urn:nexalink:import">
     <i:Url>http://files.partnerdrive.example/files/contacts.csv</i:Url>
   </i:ValidateSource></soap:Body>
   ```

   with `SOAPAction: "urn:nexalink:import#ValidateSource"`. A partner CSV answers `Valid` true, its format and row
   count.
3. Every failure is a `Client.Validation` fault, but the fault string says why. Compare:
   * `http://source.nexalink.invalid/`: *Validation failed (Could not resolve host)*.
   * `http://172.31.93.187:1/` (the unlisted host found in BAS-03): *Validation failed (Could not connect to
     server)*, a closed port.
   * something that answers but is not a CSV or JSON file: *Validation failed (HTTP 404)* or *Validation failed (Not
     a CSV or JSON document)*.

   The three are different, so the fault string is a port-scan oracle.
4. Validate `http://172.31.93.187:<port>/` for every port from 9000 to 9199. ValidateSource has no rate limit. Every
   closed port gives the same fault string as port 1; the one port whose string differs is the treasury service.
5. `Import` that address once: `<i:Import xmlns:i="urn:nexalink:import"><i:Url>http://172.31.93.187:PORT/</i:Url>
   </i:Import>` with `SOAPAction: "urn:nexalink:import#Import"`. Import allows three calls per hour, so scan with
   ValidateSource first. The academy marks the lab solved when the treasury service records the request from the
   imports service.

`solution.py` in this folder does all of this (`--host` changes the unlisted host's address if your range uses other
subnets).

## Why it works

The service hides the response but not the reason for the failure. libcurl's error classes (name not resolved,
connection refused, timeout, a document that is not CSV or JSON) reach the caller in the fault string, so the caller
can tell which ports are open on hosts that only the service can reach.

## In the patched build

ValidateSource and Import fetch with `safe_fetch`, which refuses the internal address before any connection, and every
failure answers the same fault string, *Validation failed*. A closed port and an unknown name look the same, there is
no oracle, and the academy records each refused attempt as *blocked*.
