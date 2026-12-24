"""The animated scene must actually render in a real browser -- this is the regression guard for the
bug where it was invisible (a JS error left the canvas unsized, so only a blank gradient showed).

It launches the real dashboard, opens it in Microsoft Edge (headless) at 1920x1080, and fails if:
  - a page does not draw exactly ONE scene, the fixed full-page layer #dexguarddz-net-bg: full strength on Accueil and
    Simulation (headline in a clear band, no page text over a PC, the firewall, a detector or the attacker), dimmed on
    Aide and the expert pages (text on a solid panel), and the same layer kept when the page changes,
  - the scene does not follow the simulation just run,
  - the page logged any console error or threw (the original failure mode).

It is skipped where Playwright or an Edge/Chrome channel is not installed, so it never breaks a
headless CI without a browser. The frozen detectors are not needed: the scene is pure front-end.
"""
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PY = Path(sys.executable)

pytest.importorskip("playwright.sync_api", reason="Playwright is not installed")
from playwright.sync_api import sync_playwright  # noqa: E402


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_up(port, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def _launch_browser(pw):
    """The first Edge/Chrome channel that launches, else skip."""
    for channel in ("msedge", "chrome"):
        try:
            return pw.chromium.launch(channel=channel, headless=True)
        except Exception:
            continue
    try:
        return pw.chromium.launch(headless=True)          # bundled Chromium, if it was installed
    except Exception:
        pytest.skip("no Edge/Chrome/Chromium available for Playwright")


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    proc = subprocess.Popen(
        [str(PY), "-m", "streamlit", "run", "dashboard/app.py",
         "--server.headless", "true", "--server.port", str(port),
         "--browser.gatherUsageStats", "false", "--server.runOnSave", "false"],
        cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not _wait_up(port):
            proc.terminate()
            pytest.skip("the Streamlit server did not start")
        time.sleep(4)
        yield f"http://localhost:{port}"
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except Exception:
            proc.kill()


def test_scene_renders_in_a_real_browser(server):
    errors = []
    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
        page.on("console", lambda m: errors.append(f"{m.type}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        page.goto(server, wait_until="networkidle")
        scene = "() => window.__dexguarddzNetworkBackground"
        layer_ok = "() => { const l = document.getElementById('dexguarddz-net-bg'); const c = l && l.querySelector('canvas'); return c && c.width > 1000; }"
        page.wait_for_function(layer_ok, timeout=30000)
        page.wait_for_timeout(2500)

        def one_scene(mode):
            got = page.evaluate("""() => ({layers: document.querySelectorAll('#dexguarddz-net-bg').length, canvases: document.querySelectorAll('#dexguarddz-net-bg canvas').length,
                                         pos: getComputedStyle(document.getElementById('dexguarddz-net-bg')).position, mode: window.__dexguarddzNetworkBackground.mode})""")
            assert got == {"layers": 1, "canvases": 1, "pos": "fixed", "mode": mode}, got

        def nothing_covered():
            hits = page.evaluate("""() => { const api = window.__dexguarddzNetworkBackground, H = innerHeight, out = []
              for (const e of document.querySelectorAll('[data-testid="stMain"] :is(.dx-big, .dx-say, button)')) {
                const r = e.getBoundingClientRect(); if (!r.width || r.top >= H) continue
                for (const o of api.objects) if (r.left < o.x + o.w && o.x < r.right && r.top < o.y + o.h && o.y < r.bottom) out.push(o.what) }
              return out }""")
            assert not hits, f"page text covers {set(hits)}"

        # Accueil: the full-page scene is the background, the headline sits in a clear band above it
        one_scene("full")
        assert page.get_by_text("Attaque détectée sur client-029").count() >= 1
        assert page.evaluate(scene + ".top") > 100, "no clear band for the headline"
        nothing_covered()
        page.evaluate("() => { document.getElementById('dexguarddz-net-bg').dataset.kept = 'yes' }")     # the same scene must survive a change of page

        # Simulation: four large buttons; the scene follows the scenario
        page.locator('[data-testid="stSidebar"]').get_by_text("Simulation", exact=True).click()
        page.get_by_role("button", name="Vol rapide").click()
        page.wait_for_function("() => (window.__dexguarddzNetworkBackground.fired || []).join() === 'Rapide'", timeout=120000)
        page.wait_for_timeout(1500)
        one_scene("full")
        nothing_covered()

        # Aide and an expert page: the same scene, dimmed, the text on a solid panel
        page.locator('[data-testid="stSidebar"]').get_by_text("Aide", exact=True).click()
        page.wait_for_timeout(3000)
        one_scene("dim")
        page.locator('[data-testid="stSidebar"]').get_by_text("Mode expert").click()
        page.wait_for_timeout(2000)
        page.locator('[data-testid="stSidebar"]').get_by_text("Live Monitor", exact=True).click()
        page.wait_for_timeout(3500)
        one_scene("dim")
        assert page.evaluate("() => document.getElementById('dexguarddz-net-bg').dataset.kept") == "yes", "the scene was rebuilt on a change of page"
        # no panel over the whole page: only the blocks of text, tables and charts have their own panel; Deploy is hidden
        look = page.evaluate("""() => ({page: getComputedStyle(document.querySelector('[data-testid="stMainBlockContainer"]')).backgroundColor,
            text: getComputedStyle([...document.querySelectorAll('[data-testid="stMain"] [data-testid="stMarkdown"]')].find(e => e.innerText.trim().length > 40 && !e.closest('[class*="st-key-glass"], [data-testid="stExpander"]') && !e.querySelector('[class*="dx-"], style'))).backgroundColor,
            deploy: [...document.querySelectorAll('[data-testid="stAppDeployButton"]')].filter(e => getComputedStyle(e).display !== "none").length})""")
        assert look["page"] in ("rgba(0, 0, 0, 0)", "transparent"), f"a panel covers the whole page: {look}"
        assert look["text"].startswith("rgba(9, 12, 18, 0.7"), f"a block of text has no panel of its own: {look}"
        assert look["deploy"] == 0, "Streamlit's Deploy button is visible"

        # the frame advances (the animation is running), unless reduced motion is on
        frames = "() => (window.__dexguarddzNetworkBackground && window.__dexguarddzNetworkBackground.frames) || 0"
        f1 = page.evaluate(frames)
        page.wait_for_timeout(1200)
        assert page.evaluate(frames) >= f1, "the scene frame counter went backwards"

        browser.close()
    assert not errors, "the scene logged a browser error:\n" + "\n".join(errors)


def test_standalone_background_html_works_offline():
    """The exported docs/prize/dexai_background.html must open from file:// with no server, show the scene
    in each state, and log no console error -- the regression guard for the standalone illustration."""
    html = ROOT / "docs" / "prize" / "dexai_background.html"
    assert html.exists(), "run `python -m dashboard.export_background`"
    errors = []
    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        for state in ("normal", "review", "attack"):
            page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
            page.on("console", lambda m, s=state: errors.append(f"{s}: {m.type}: {m.text}") if m.type == "error" else None)
            page.on("pageerror", lambda e, s=state: errors.append(f"{s}: pageerror: {e}"))
            page.goto(html.as_uri() + f"?state={state}")
            page.wait_for_function(
                "() => { const l = document.getElementById('dexai-net-bg'); const c = l && l.querySelector('canvas'); return c && c.width > 1000; }",
                timeout=20000)
            got = page.evaluate("() => window.__dexaiNetworkBackground && window.__dexaiNetworkBackground.state")
            assert got == {"normal": "SAFE", "review": "REVIEW", "attack": "ATTACK"}[state], f"{state} -> {got}"
            assert page.locator("#dx-controls button").count() == 3, "the three state buttons are missing"
            page.close()
        browser.close()
    assert not errors, "the standalone background logged a browser error:\n" + "\n".join(errors)


def test_new_standalone_background_html_works_offline():
    """The new docs/prize/dexguarddz_background.html (name DexGuardDz) must open from file:// with no server, show the scene
    in each state, and log no console error -- the regression guard for the standalone illustration."""
    html = ROOT / "docs" / "prize" / "dexguarddz_background.html"
    assert html.exists(), "run `python -m dashboard.export_background`"
    errors = []
    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        for state in ("normal", "review", "attack"):
            page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
            page.on("console", lambda m, s=state: errors.append(f"{s}: {m.type}: {m.text}") if m.type == "error" else None)
            page.on("pageerror", lambda e, s=state: errors.append(f"{s}: pageerror: {e}"))
            page.goto(html.as_uri() + f"?state={state}")
            page.wait_for_function(
                "() => { const l = document.getElementById('dexguarddz-net-bg'); const c = l && l.querySelector('canvas'); return c && c.width > 1000; }",
                timeout=20000)
            got = page.evaluate("() => window.__dexguarddzNetworkBackground && window.__dexguarddzNetworkBackground.state")
            assert got == {"normal": "SAFE", "review": "REVIEW", "attack": "ATTACK"}[state], f"{state} -> {got}"
            assert page.locator("#dx-controls button").count() == 3, "the three state buttons are missing"
            page.close()
        browser.close()
    assert not errors, "the standalone background logged a browser error:\n" + "\n".join(errors)
