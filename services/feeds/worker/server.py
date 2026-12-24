"""The feeds worker: feeds, discovery, media previews and the feed APIs (requests, feedparser), with the ingest
console on loopback :8003."""
import requests
import urllib3

from nexalink_worker.main import run

from . import console

if __name__ == "__main__":
    run("feeds", "requests", {"requests": requests.__version__, "urllib3": urllib3.__version__}, "optional",
        "worker.ops", consoles=((console.app, console.PORT),))
