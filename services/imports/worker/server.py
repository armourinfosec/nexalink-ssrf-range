"""NexaLink imports service (requests)."""
import requests
import urllib3

from nexalink_worker.main import run

if __name__ == "__main__":
    run("imports", "requests", {"requests": requests.__version__, "urllib3": urllib3.__version__},
        "optional", "worker.ops")
