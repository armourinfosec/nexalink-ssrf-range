"""The academy in both themes at 1280 and 390 px (PLAN §8, "Academy captures"): every page loads, nothing scrolls
sideways, and the dark theme has no light patches. Runs Chromium through Playwright against the gateway's :8090."""
from __future__ import annotations

import os

import pytest

from conftest import load_labs
from nexalink_e2e import ACADEMY_URL

LABS = load_labs()


def _pages() -> list[str]:
    pages = ["/", "/progress", "/callbacks", "/exploit", "/dns", "/accounts", "/environment", "/docs"]
    picks = [next((lab for lab in LABS if lab["difficulty"] == "Beginner" and "api" not in lab), None),
             next((lab for lab in LABS if "api" in lab and lab["difficulty"] not in ("Very Hard", "Insane")), None),
             next((lab for lab in LABS if lab["difficulty"] == "Insane"), None)]
    return pages + [f"/labs/{lab['id']}" for lab in picks if lab]


PAGES = _pages()

# Light patches: a visible block of at least 2,000 px² whose own background is light (relative luminance > 0.6)
# while the page is in the dark theme. Badges, pills and icons are smaller than that.
PROBE = """
() => {
  const lum = (c) => {
    const m = c.match(/rgba?\\(([^)]+)\\)/); if (!m) return null;
    const p = m[1].split(',').map(s => parseFloat(s));
    if (p.length === 4 && p[3] < 0.5) return null;
    const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(p[0]) + 0.7152 * f(p[1]) + 0.0722 * f(p[2]);
  };
  const patches = [];
  for (const el of document.querySelectorAll('body *')) {
    const r = el.getBoundingClientRect();
    if (r.width * r.height < 2000 || r.width === 0 || r.height === 0) continue;
    const st = getComputedStyle(el);
    if (st.visibility === 'hidden' || st.display === 'none') continue;
    const l = lum(st.backgroundColor);
    if (l !== null && l > 0.6) patches.push(el.tagName.toLowerCase() + (el.className ? '.' + String(el.className).split(' ')[0] : ''));
  }
  return {
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    theme: document.documentElement.getAttribute('data-theme'),
    body: lum(getComputedStyle(document.body).backgroundColor),
    patches: patches.slice(0, 10),
  };
}
"""


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium"),
                              args=["--no-sandbox", "--disable-dev-shm-usage"])
        yield b
        b.close()


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("path", PAGES)
def test_page_in_theme_and_width(browser, path, theme, width):
    context = browser.new_context(viewport={"width": width, "height": 900}, color_scheme=theme)
    context.add_init_script(f"try {{ localStorage.setItem('academy-theme', '{theme}'); }} catch (e) {{}}")
    page = context.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    try:
        # "load", not "networkidle": the solve notifications keep a stream open on every page.
        resp = page.goto(ACADEMY_URL + path, wait_until="load", timeout=30000)
        assert resp is not None and resp.status == 200, f"{path}: HTTP {resp.status if resp else 'none'}"
        page.wait_for_function("document.fonts.status === 'loaded'", timeout=10000)
        page.wait_for_timeout(400)
        result = page.evaluate(PROBE)
    finally:
        context.close()
    assert not errors, f"{path}: script errors {errors}"
    assert result["theme"] == theme, f"{path}: the page is in the {result['theme']} theme, expected {theme}"
    assert result["scrollWidth"] <= result["innerWidth"], \
        f"{path} at {width} px scrolls sideways ({result['scrollWidth']} > {result['innerWidth']})"
    if theme == "dark":
        assert result["body"] is not None and result["body"] < 0.2, f"{path}: the dark page background is light"
        assert not result["patches"], f"{path}: light patches in the dark theme: {result['patches']}"
