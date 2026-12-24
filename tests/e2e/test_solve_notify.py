"""The shared solve-notification contract (templates/solve-notification.md, "Done when"), through the gateway on
both surfaces: the app origin (:8080) and the academy origin (:8090)."""
from __future__ import annotations

import hashlib
import json
import os
import queue
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from conftest import load_labs
from nexalink_e2e import ACADEMY_URL, APP_URL, Ctx, Http
from test_labs import exploit_module

SHARED = Path(os.environ.get("SOLVE_STATIC", "/opt/nexalink/solve_static"))
ORIGINS = {"app": APP_URL, "academy": ACADEMY_URL}
LAB = next((lab for lab in load_labs() if lab["code"] == "BAS-01"), None)
TAG = '<script src="/__solve/notify.js" data-surface="app" defer></script>'


def set_in_app(value: bool, origin: str = APP_URL) -> None:
    resp = Http(origin).post("/__solve/settings", json={"in_app": value})
    assert resp.status == 204, f"settings POST: HTTP {resp.status}"


def solve_bas01(academy) -> None:
    assert LAB, "BAS-01 is missing from the catalogue"
    academy.prepare(LAB["id"], "vulnerable")
    exploit_module(LAB).exploit(Ctx(LAB, "vulnerable", academy))


class Stream:
    """Reads /__solve/events in a thread; events land in a queue as (event, data) pairs."""

    def __init__(self, origin: str):
        self.events: queue.Queue = queue.Queue()
        req = urllib.request.Request(origin + "/__solve/events", headers={"Accept": "text/event-stream"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.resp = opener.open(req, timeout=60)
        assert self.resp.status == 200
        assert self.resp.headers.get("Content-Type", "").startswith("text/event-stream")
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        event, data = None, []
        try:
            for raw in self.resp:
                line = raw.decode().rstrip("\r\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].strip())
                elif line == "" and event:
                    self.events.put((event, json.loads("\n".join(data)) if data else None))
                    event, data = None, []
        except (OSError, ValueError, AttributeError):   # AttributeError: http.client, once the stream is closed
            pass

    def until(self, check, timeout: float) -> list:
        seen, deadline = [], time.time() + timeout
        while time.time() < deadline:
            try:
                item = self.events.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            seen.append(item)
            if check(item):
                return seen
        raise AssertionError(f"no matching event within {timeout} s; saw {seen}")

    def drain(self, seconds: float) -> list:
        seen, deadline = [], time.time() + seconds
        while time.time() < deadline:
            try:
                seen.append(self.events.get(timeout=max(0.05, deadline - time.time())))
            except queue.Empty:
                pass
        return seen

    def close(self):
        try:
            self.resp.close()
        except OSError:
            pass


@pytest.fixture(autouse=True)
def switch_on():
    set_in_app(True)
    yield
    set_in_app(True)


@pytest.mark.parametrize("surface", ["app", "academy"])
def test_settings_endpoint(surface):
    origin = ORIGINS[surface]
    http = Http(origin)
    assert http.get("/__solve/settings").json() == {"in_app": True}
    assert http.post("/__solve/settings", data={"in_app": "false"}).status == 415
    assert http.post("/__solve/settings", json={"in_app": "no"}).status == 400
    assert http.post("/__solve/settings", json={"in_app": False}).status == 204
    other = ORIGINS["academy" if surface == "app" else "app"]
    assert Http(other).get("/__solve/settings").json() == {"in_app": False}, "the two surfaces disagree"
    assert http.get("/__solve/nothing-here").status == 404


@pytest.mark.parametrize("name,ctype", [("notify.js", "text/javascript"), ("notify-worker.js", "text/javascript"),
                                        ("notify.css", "text/css")])
@pytest.mark.parametrize("surface", ["app", "academy"])
def test_shared_files_byte_for_byte(surface, name, ctype):
    resp = Http(ORIGINS[surface]).get(f"/__solve/{name}")
    assert resp.status == 200
    assert hashlib.sha256(resp.body).hexdigest() == hashlib.sha256((SHARED / name).read_bytes()).hexdigest()
    assert resp.header("Content-Type").startswith(ctype)
    assert "max-age=3600" in resp.header("Cache-Control")


def test_app_pages_get_the_tag_and_keep_their_csp():
    page = Http(APP_URL).get("/login")
    assert page.status == 200
    assert (TAG + "</body>") in page.text, "the gateway did not add the script before </body>"
    assert page.text.count(TAG) == 1
    csp = page.header("Content-Security-Policy")
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    api = Http(APP_URL).get("/api/v2/openapi.json")
    assert api.header("Content-Type").startswith("application/json")
    assert "__solve" not in api.text


def test_a_solve_reaches_the_stream_in_order_and_a_reset_removes_it(academy):
    stream = Stream(APP_URL)
    try:
        first = stream.until(lambda e: e[0] == "settings", 5)
        assert first[-1][1] == {"in_app": True}
        set_in_app(False)
        set_in_app(True)
        solve_bas01(academy)            # no academy page is open: the academy's timer relays the solve
        seen = stream.until(lambda e: e[0] == "solved" and e[1]["lab"] == LAB["id"], 15)
    finally:
        stream.close()
    settings = [d["in_app"] for e, d in seen if e == "settings"]
    assert settings[-2:] == [False, True], f"switch changes out of order: {seen}"
    solved = seen[-1][1]
    assert set(solved) >= {"lab", "title", "generation", "solved_at", "academy_url"}
    assert solved["title"] == LAB["title"]
    assert solved["academy_url"].startswith("http://gateway:") and solved["academy_url"].endswith(f"/labs/{LAB['id']}")

    replay = Stream(ACADEMY_URL)
    try:
        events = replay.until(lambda e: e[0] == "solved" and e[1]["lab"] == LAB["id"], 5)
        assert events[-1][1]["solved_at"] == solved["solved_at"], "a replay changed the solve time"
        assert events[-1][1]["academy_url"].startswith(ACADEMY_URL.rsplit(":", 1)[0])
    finally:
        replay.close()

    academy.reset(LAB["id"])
    after = Stream(APP_URL)
    try:
        events = after.drain(4)
    finally:
        after.close()
    assert not [d for e, d in events if e == "solved" and d["lab"] == LAB["id"]], "a reset solve was replayed"


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium"),
                              args=["--no-sandbox", "--disable-dev-shm-usage"])
        yield b
        b.close()


def _visible(page, selector: str, timeout: float = 15000) -> bool:
    try:
        page.locator(selector).first.wait_for(state="visible", timeout=timeout)
        return True
    except Exception:  # noqa: BLE001 - Playwright's TimeoutError
        return False


def test_pill_on_the_first_tab_only_and_solves_still_show(browser, academy):
    context = browser.new_context(viewport={"width": 1280, "height": 900})
    try:
        first = context.new_page()
        first.goto(APP_URL + "/login", wait_until="load")
        assert _visible(first, "solve-notify .pill"), "no pill on the first launch"
        first.goto(APP_URL + "/forgot", wait_until="load")
        assert _visible(first, "solve-notify .pill"), "the pill left the first tab's other pages"
        second = context.new_page()
        second.goto(APP_URL + "/login", wait_until="load")
        assert not _visible(second, "solve-notify .pill", 2000), "a later tab shows the pill"
        solve_bas01(academy)
        assert _visible(second, "solve-notify .toast", 20000), "no toast in the app"
        assert _visible(second, "solve-notify-banner .banner", 5000), "no banner in the app"
        assert LAB["title"] in second.locator("solve-notify-banner .banner").inner_text()
    finally:
        context.close()


def test_a_tab_opened_after_progress_is_cleared_hears_nothing_and_a_new_solve_reaches_every_tab(browser, academy):
    """One app tab is open while a lab is solved; progress is cleared; a second app tab of the same browser (so of
    the same shared worker) opens within the 10-minute replay window. The server's replay leaves the cleared solve
    out, and the worker must not tell the new tab about it from its own memory either."""
    context = browser.new_context(viewport={"width": 1280, "height": 900})
    try:
        first = context.new_page()
        first.goto(APP_URL + "/login", wait_until="load")
        solve_bas01(academy)
        assert _visible(first, "solve-notify-banner .banner", 20000), "the open tab did not hear the solve"
        academy.action("/progress/reset")                       # Reset all progress: the lab itself stays solved
        second = context.new_page()
        second.goto(APP_URL + "/forgot", wait_until="load")
        assert not _visible(second, "solve-notify-banner .banner", 5000), "a tab opened later shows the cleared solve"
        assert not _visible(second, "solve-notify .toast", 1000), "a tab opened later toasts the cleared solve"

        first.locator("solve-notify-banner .banner button.close").click()       # so a new banner is news
        assert not _visible(first, "solve-notify-banner .banner", 1000)
        first.wait_for_function("() => !document.querySelector('solve-notify').shadowRoot.querySelector('.toast')",
                                timeout=15000)                   # the first solve's toast has gone
        solve_bas01(academy)                                     # reset (a new generation), then solved again
        for name, page in (("first", first), ("second", second)):
            assert _visible(page, "solve-notify .toast", 20000), f"the new solve did not toast in the {name} tab"
            assert _visible(page, "solve-notify-banner .banner", 5000), f"no banner for the new solve in the {name} tab"
            assert LAB["title"] in page.locator("solve-notify-banner .banner").inner_text()
    finally:
        context.close()


def test_picking_off_in_the_pill_sets_the_switch_and_removes_the_pill(browser):
    context = browser.new_context(viewport={"width": 390, "height": 800})
    try:
        page = context.new_page()
        page.goto(APP_URL + "/login", wait_until="load")
        assert _visible(page, "solve-notify .pill")
        page.locator("solve-notify .pill button", has_text="Off").click()
        deadline = time.time() + 5
        while Http(APP_URL).get("/__solve/settings").json()["in_app"] and time.time() < deadline:
            time.sleep(0.2)
        assert Http(APP_URL).get("/__solve/settings").json() == {"in_app": False}
        page.reload(wait_until="load")
        assert not _visible(page, "solve-notify .pill", 2000), "the pill came back after a reload"
    finally:
        context.close()
