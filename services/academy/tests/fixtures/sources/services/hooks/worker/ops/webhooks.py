"""Fixture source for the academy's code view (read as text, never imported)."""
import requests
from nexalink_fetch.safe import safe_fetch


# @region bas-01-vulnerable
def send_test(url, event):
    # The URL comes straight from the form.
    response = requests.post(url, json=event, timeout=10)
    return {"status": response.status_code, "body": response.text[:4096]}
# @endregion bas-01-vulnerable


# @region bas-01-secure
def send_test_secure(url, event):
    response = safe_fetch(url, method="POST", body=event, purpose="webhook-test")
    return {"status": response.status, "body": response.text[:4096]}
# @endregion bas-01-secure


# @region empty-region
# @endregion empty-region
