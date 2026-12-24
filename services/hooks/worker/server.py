"""NexaLink hooks service (requests)."""
import requests
import urllib3

from nexalink_worker.main import run

from worker import console

if __name__ == "__main__":
    run("hooks", "requests", {"requests": requests.__version__, "urllib3": urllib3.__version__},
        "required", "worker.ops", consoles=[(console.build, console.PORT)])
