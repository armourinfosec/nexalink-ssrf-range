"""NexaLink export service: PDF exports (WeasyPrint), screenshots, SVG logos and HTML reports (Chromium)."""
import importlib.metadata as md

import requests

from nexalink_worker.main import run

if __name__ == "__main__":
    run("export", "weasyprint+chromium", {"weasyprint": md.version("weasyprint"), "playwright": md.version("playwright"),
                                          "requests": requests.__version__}, "optional", "worker.ops")
