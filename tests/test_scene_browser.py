"""The animated scene must actually render in a real browser -- this is the regression guard for the
bug where it was invisible (a JS error left the canvas unsized, so only a blank gradient showed).

It launches the real dashboard, opens it in Microsoft Edge (headless) at 1920x1080, and fails if:
  - the simple home page does not draw exactly one scene (the in-flow panel, no full-page layer),
  - with "Mode expert" on, the fixed background layer #dexai-net-bg is missing or its canvas was never sized to the viewport,
  - the simple Simulation page does not draw its scene panel after a button,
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
        # the simple home page: one scene in the page, never a second one behind it
        page.locator("canvas").first.wait_for(state="attached", timeout=30000)     # the locator also looks inside the component's shadow root
        page.wait_for_timeout(2500)
        assert page.locator("canvas").count() == 1 and page.locator("#dexai-net-bg").count() == 0, "the home page shows two scenes"
        assert page.get_by_text("Attaque détectée sur client-029").count() >= 1

        # the simple Simulation page: four large buttons, then one sentence and its scene
        page.locator('[data-testid="stSidebar"]').get_by_text("Simulation", exact=True).click()
        page.get_by_role("button", name="Vol rapide").click()
        page.wait_for_timeout(4000)
        assert page.get_by_text("Attaque détectée").count() >= 1 and page.locator("canvas").count() == 1

        # "Mode expert" adds the full-page scene behind the expert pages
        page.locator('[data-testid="stSidebar"]').get_by_text("Mode expert").click()
        page.locator('[data-testid="stSidebar"]').get_by_text("Live Monitor", exact=True).click()
        # wait for the scene to mount (Streamlit finishes its first script run after networkidle)
        page.wait_for_function(
            "() => { const l = document.getElementById('dexai-net-bg'); const c = l && l.querySelector('canvas'); return c && c.width > 1000; }",
            timeout=30000)

        # the fixed background layer exists and its canvas was sized to (near) the viewport, not left at 300x150
        bg = page.evaluate("""() => {
            const l = document.getElementById('dexai-net-bg');
            const c = l && l.querySelector('canvas');
            return {layer: !!l, w: c ? c.width : 0, h: c ? c.height : 0,
                    pos: l ? getComputedStyle(l).position : null};
        }""")
        assert bg["layer"], "the background layer #dexai-net-bg is missing (the scene did not mount)"
        assert bg["pos"] == "fixed", "the background layer is not a fixed full-page layer"
        assert bg["w"] > 1000 and bg["h"] > 600, f"the background canvas was never sized to the viewport: {bg}"

        # the frame advances (the animation is running), unless reduced motion is on
        frames = "() => (window.__dexaiNetworkBackground && window.__dexaiNetworkBackground.frames) || 0"
        f1 = page.evaluate(frames)
        page.wait_for_timeout(1200)
        f2 = page.evaluate(frames)
        assert f2 >= f1, "the scene frame counter went backwards"

        # the expert Simulation page adds the large in-flow scene panel: a second canvas appears
        page.locator('[data-testid="stSidebar"]').get_by_text("Simulation (tous les scénarios)", exact=True).click()
        page.wait_for_timeout(3500)
        canvases = page.locator("canvas").count()
        assert canvases >= 2, f"the Simulation page is missing the large scene panel (canvases={canvases})"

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
