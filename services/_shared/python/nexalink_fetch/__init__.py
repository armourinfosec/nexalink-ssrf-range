"""NexaLink's server-side request libraries (Python).

* `nexalink_fetch.safe`: `safe_fetch`, the one way secure code makes a request (PLAN §5.0, rules R1–R9).
* `nexalink_fetch.policy`: the destination policy (`services/_shared/policy.json`).
* `nexalink_fetch.clients`: the engines vulnerable code uses (pycurl/libcurl, `urllib.request`), recording every
  connection for the validator.
* `nexalink_fetch.proxy`: the per-job policy proxy every request of the server-side Chromium goes through.
"""
