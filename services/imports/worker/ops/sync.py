"""Data sync: previewing a remote source before it is saved (the Data sync page, POST /api/v2/sync-sources,
POST /api/v1/sync-sources, the beta API's previewSyncSource) and connecting the CI server (connectCi).

A preview is the first 512 bytes of whatever the source returned; the beta check answers only ok.
"""
from __future__ import annotations

from urllib.parse import urlsplit

import requests
from nexalink_fetch.clients import curl_fetch
from nexalink_worker.runtime import OpError

from .. import documents
from ..fetching import checked, curl_body, curl_usable, url_param

CI_CONNECT_URL = "http://ci.nexalink.internal:8080/api/integrations/connect"


def _preview(body: bytes) -> dict:
    return {"preview": documents.preview(body, 512), "bytes": len(body), "status": "ok"}


def _checked_preview(ctx, params, actor):
    url = url_param(params)
    return _preview(checked(url).body)       # safe_fetch: R5 allows http and https only, on every hop


# @region sch-02-gopher-redis-vulnerable
def sync_preview_vulnerable(ctx, params, actor):
    url = url_param(params)
    if urlsplit(url).scheme == "file":       # added after an incident: a blocklist of one scheme
        raise OpError("Local files can't be used as a sync source.", kind="invalid")
    res = curl_fetch(url)                    # libcurl's default protocol list: gopher, dict, ftp, smtp, ...
    return _preview(curl_body(res))
# @endregion sch-02-gopher-redis-vulnerable


# @region sch-02-gopher-redis-secure
def sync_preview_secure(ctx, params, actor):
    return _checked_preview(ctx, params, actor)
# @endregion sch-02-gopher-redis-secure


def api_sync_source_vulnerable(ctx, params, actor):
    url = url_param(params)                  # web checked the scheme only when "source" was a string
    res = curl_fetch(url)                    # so dict:// from {"source": {"url": ...}} reaches libcurl
    return _preview(curl_body(res))


# @region rest-08-typed-source-dict-secure
def api_sync_source_secure(ctx, params, actor):
    return _checked_preview(ctx, params, actor)   # R5 in the worker, whatever JSON type the URL came in
# @endregion rest-08-typed-source-dict-secure


# @region rest-ins-03-sync-vault-vulnerable
def v1_sync_source_vulnerable(ctx, params, actor):
    url = url_param(params)
    if url.startswith("file:"):              # case-sensitive: FILE:///… is not "file:"
        raise OpError("Local files can't be used as a sync source.", kind="invalid")
    res = curl_fetch(url)                    # libcurl accepts FILE:, and gopher: carries AUTH and GET to the cache
    return _preview(curl_body(res))
# @endregion rest-ins-03-sync-vault-vulnerable


# @region rest-ins-03-sync-vault-secure
def v1_sync_source_secure(ctx, params, actor):
    return _checked_preview(ctx, params, actor)   # R1 parses the scheme (lower case) and R5 allows http(s) only
# @endregion rest-ins-03-sync-vault-secure


def connect_ci(ctx, params, actor):
    """connectCi: hand a CI token to the build server (a fixed internal address, the same in both builds)."""
    token = str(params.get("token") or "").strip()
    if not token or len(token) > 200:
        raise OpError("Enter the token from the CI server.", kind="invalid", status=400)
    try:
        resp = requests.post(CI_CONNECT_URL, json={"token": token}, timeout=5, allow_redirects=False)
    except requests.RequestException:
        raise OpError("The CI server is not answering. Try again later.", kind="unavailable") from None
    if resp.status_code in (401, 403):
        raise OpError("The CI server did not accept that token.", kind="rejected")
    try:
        data = resp.json()
    except ValueError:
        data = {}
    if resp.status_code != 200 or not data.get("connected"):
        raise OpError("The CI server did not accept that token.", kind="rejected")
    out = {"connected": True, "integration": str(data.get("integration") or ""),
           "server": str(data.get("server") or "")}
    if data.get("release_vault_passphrase"):
        out["release_vault_passphrase"] = str(data["release_vault_passphrase"])
    return out


# @region gql-ins-02-ci-hook-vulnerable
def beta_preview_vulnerable(ctx, params, actor):
    url = url_param(params)
    res = curl_fetch(url)                    # every protocol: gopher:// can carry a whole HTTP POST
    return {"ok": curl_usable(res)}


def beta_connect_ci_vulnerable(ctx, params, actor):
    return connect_ci(ctx, params, actor)    # the CI server returns the release vault passphrase for its hook token
# @endregion gql-ins-02-ci-hook-vulnerable


# @region gql-ins-02-ci-hook-secure
def beta_preview_secure(ctx, params, actor):
    url = url_param(params)
    checked(url)                             # R5 refuses gopher; R2–R4 refuse ci.nexalink.internal
    return {"ok": True}


def beta_connect_ci_secure(ctx, params, actor):
    return connect_ci(ctx, params, actor)    # unchanged: without the hook token there is nothing to connect
# @endregion gql-ins-02-ci-hook-secure


def register(worker):
    worker.lab_op("sync.source_preview", "sch-02-gopher-redis", sync_preview_vulnerable, sync_preview_secure)
    worker.lab_op("api.sync_sources.create", "rest-08-typed-source-dict", api_sync_source_vulnerable,
                  api_sync_source_secure)
    worker.lab_op("api.v1.sync_sources", "rest-ins-03-sync-vault", v1_sync_source_vulnerable, v1_sync_source_secure)
    worker.lab_op("gql.preview_sync_source", "gql-ins-02-ci-hook", beta_preview_vulnerable, beta_preview_secure)
    worker.lab_op("gql.ci.connect", "gql-ins-02-ci-hook", beta_connect_ci_vulnerable, beta_connect_ci_secure)
