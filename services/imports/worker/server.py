"""NexaLink imports service: data imports, data sync and the import SOAP services.

Engines: libcurl 8.14.1 through pycurl, urllib.request (Python 3.12) and requests (safe_fetch). The service console
listens on 127.0.0.1:8004 and [::1]:8004 only.
"""
import platform

import pycurl
import requests
import urllib3
from nexalink_worker.main import run

from worker import console

if __name__ == "__main__":
    curl = pycurl.version_info()
    run("imports", "pycurl", {"pycurl": pycurl.version.split()[0].split("/")[-1], "libcurl": curl[1],
                              "python": platform.python_version(), "requests": requests.__version__,
                              "urllib3": urllib3.__version__},
        "optional", "worker.ops", consoles=[(console.app, console.PORT)])
