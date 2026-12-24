"""HTTP clients for the validator's academy API (docs/contracts.md §9) and the outside service's control API
(the exploit server, the callback listener and the DNS zone). Standard library only; never through a proxy."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request


class ServiceError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _JsonClient:
    name = "service"
    token_header = ""

    def __init__(self, base_url: str, token: str, timeout: float = 6.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _call(self, method: str, path: str, body: dict | None = None, timeout: float | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else (b"{}" if method in ("POST", "PUT") else None)
        headers = {self.token_header: self.token, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=data, method=method, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through an env proxy
        try:
            with opener.open(req, timeout=timeout or self.timeout) as resp:
                payload = json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                error = json.loads(exc.read() or b"{}").get("error", "")
                detail = error.get("message", "") if isinstance(error, dict) else str(error)
            except (ValueError, AttributeError):
                pass
            raise ServiceError(detail or f"HTTP {exc.code}", exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ServiceError(f"the {self.name} is unreachable ({getattr(exc, 'reason', exc)})") from None
        except ValueError:
            raise ServiceError(f"invalid response from the {self.name}") from None
        if not isinstance(payload, dict):
            raise ServiceError(f"invalid response from the {self.name}")
        return payload


class ValidatorClient(_JsonClient):
    name = "validator"
    token_header = "X-Academy-Token"

    def __init__(self, base_url: str, token: str, timeout: float = 6.0, reset_timeout: float = 90.0):
        super().__init__(base_url, token, timeout)
        self.reset_timeout = reset_timeout

    def health(self) -> dict:
        return self._call("GET", "/healthz")

    def labs(self) -> dict:
        """{"labs": [view], "app": {"reachable"}, "services": {...}}"""
        return self._call("GET", "/v1/labs")

    def lab(self, lab_id: str) -> dict:
        """The lab view plus "activity"."""
        return self._call("GET", f"/v1/labs/{urllib.parse.quote(lab_id, safe='')}")

    def launch(self, lab_id: str) -> dict:
        return self._call("POST", f"/v1/labs/{urllib.parse.quote(lab_id, safe='')}/launch",
                          timeout=self.reset_timeout)

    def set_mode(self, lab_id: str, mode: str) -> dict:
        return self._call("POST", f"/v1/labs/{urllib.parse.quote(lab_id, safe='')}/mode", {"mode": mode},
                          timeout=self.reset_timeout)

    def reset(self, lab_id: str) -> dict:
        return self._call("POST", f"/v1/labs/{urllib.parse.quote(lab_id, safe='')}/reset",
                          timeout=self.reset_timeout)

    def reset_all(self) -> dict:
        return self._call("POST", "/v1/reset-all", timeout=self.reset_timeout * 2)

    def mode_all(self, mode: str) -> dict:
        return self._call("POST", "/v1/mode-all", {"mode": mode}, timeout=self.reset_timeout)

    def environment(self) -> dict:
        return self._call("GET", "/v1/environment", timeout=20)

    def solves(self, since: int) -> dict:
        """{"solves": [{"seq", "lab", "code", "title", "at"}], "seq": n}: solves recorded after `since`."""
        return self._call("GET", f"/v1/solves?since={int(since)}")


class OutsideClient(_JsonClient):
    """The control API of `outside` (control :7300): exploit files, callbacks and the learner's DNS records."""

    name = "outside service"
    token_header = "X-Outside-Token"

    def health(self) -> dict:
        return self._call("GET", "/healthz")

    # exploit server -------------------------------------------------------------------------------------------
    def files(self) -> dict:
        """{"files": [{"path", "status", "headers": [lines], "body"}], "max": 30, "access": [...]}"""
        return self._call("GET", "/v1/exploit/files")

    def put_file(self, path: str, status: int | str, headers: str, body: str) -> dict:
        return self._call("PUT", "/v1/exploit/files",
                          {"path": path, "status": status, "headers": headers, "body": body})

    def delete_file(self, path: str) -> dict:
        return self._call("DELETE", "/v1/exploit/files?" + urllib.parse.urlencode({"path": path}))

    # callbacks ------------------------------------------------------------------------------------------------
    def callbacks(self) -> dict:
        """{"callbacks": [{"id", "kind": "http"|"dns", "at", "source", ...}]}, newest first."""
        return self._call("GET", "/v1/callbacks")

    def clear_callbacks(self) -> dict:
        return self._call("DELETE", "/v1/callbacks")

    # DNS ------------------------------------------------------------------------------------------------------
    def dns(self) -> dict:
        """{"records": [{"name", "type", "value", "ttl"}], "log": [{"id", "at", "name", "type", "source", ...}]}"""
        return self._call("GET", "/v1/dns")

    def add_record(self, name: str, rtype: str, value: str, ttl: int | str, replace: bool = True) -> dict:
        return self._call("POST", "/v1/dns/records",
                          {"name": name, "type": rtype, "value": value, "ttl": ttl, "replace": replace})

    def delete_record(self, name: str | None = None) -> dict:
        query = "?" + urllib.parse.urlencode({"name": name}) if name else ""
        return self._call("DELETE", "/v1/dns/records" + query)
