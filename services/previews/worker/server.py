"""NexaLink previews service: link previews, Spaces unfurls and short-link referrer insights (requests)."""
import requests
import urllib3

from nexalink_worker.main import run

from . import console

if __name__ == "__main__":
    run("previews", "requests", {"requests": requests.__version__, "urllib3": urllib3.__version__},
        "optional", "worker.ops", consoles=[(console.app, console.PORT)])
