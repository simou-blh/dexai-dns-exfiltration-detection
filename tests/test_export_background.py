"""The standalone background illustration (docs/prize/dexai_background.html) is FROZEN as exported in commit
3665144 (the owner asked to leave it as it is), and must be truly self-contained (works offline, no network).
The live dashboard scene (assets/network_bg.js) has moved on since: one red path now crosses every fired
detector and a grey detector says why it is grey. Re-exporting would change the illustration, so the file
is pinned by its hash instead of being compared with a fresh export. It keeps its name and its text from
before the project was renamed DexGuardDz (it shows "Gardien DEXAI"); a new export would be written to
docs/prize/dexguarddz_background.html."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "docs" / "prize" / "dexai_background.html"
FROZEN_SHA256 = "969ac7f0a2f8142bd07bdc756c4d2f1d66283ca9d6624cbc5dd56f4a70c79219"


def test_the_standalone_html_is_left_as_it_is():
    """If this fails the illustration changed. It is frozen on purpose: restore it from git, or, only if a
    new illustration is wanted, run `python -m dashboard.export_background` (it writes dexguarddz_background.html), point HTML at it
    and update FROZEN_SHA256."""
    assert HTML.exists(), "docs/prize/dexai_background.html is missing"
    assert hashlib.sha256(HTML.read_bytes()).hexdigest() == FROZEN_SHA256


def test_it_is_self_contained_and_offline():
    html = HTML.read_text(encoding="utf-8")
    assert "http://" not in html and "https://" not in html, "an external URL would break offline use"
    assert "googleapis" not in html and "cdn" not in html.lower().replace("dexai", "")
    assert "<link" not in html and 'src="http' not in html          # no external stylesheet, font or script
    assert "@import" not in html


def test_it_embeds_the_dashboard_scene_itself():
    html = HTML.read_text(encoding="utf-8")
    scene = (ROOT / "dashboard" / "assets" / "network_bg.js").read_text(encoding="utf-8")
    # a distinctive chunk of the real scene code must be present verbatim (so both stay identical)
    assert "function firewall(g, x, yTop, yBot" in html and "DexGuardDz" in scene
    assert 'firewall(g, x, yTop, yBot' in scene and 'firewall(g, x, yTop, yBot' in html
    # the module export was turned into a callable global, nothing else of the scene changed
    assert "export default" not in html and "window.__dexaiMountScene = function" in html


def test_it_offers_the_three_states_and_the_controls():
    html = HTML.read_text(encoding="utf-8")
    assert "NORMAL" in html and "\u00c0 V\u00c9RIFIER" in html and "ATTAQUE D\u00c9TECT\u00c9E" in html
    # state + detectors presets, and the keyboard controls (1/2/3 and H)
    assert "state=normal|review|attack" in html or "normal | review | attack" in html
    assert "detectors" in html
    for token in ('"1"', '"2"', '"3"', '"h"'):
        assert token in html, f"missing key handler {token}"
    # marked as a hand-chosen illustration, not a detector decision
    assert "ILLUSTRATION ONLY" in html
    assert "chosen" in html.lower() and "by hand" in html.lower()


# ---- the new illustration under the new name ------------------------------------------------------------
# docs/prize/dexguarddz_background.html: exported on 2026-12-24 from the current scene (dashboard/export_background.py),
# same three states and layout, with the name DexGuardDz. Pinned the same way. The hash is taken with LF line
# endings so a Windows checkout (CRLF) and a Linux one give the same value.
NEW_HTML = ROOT / "docs" / "prize" / "dexguarddz_background.html"
NEW_SHA256 = "eab62c0017dd544a06169b3eb2485e8549782acf7d584326611131dee0407540"


def test_the_new_standalone_html_is_pinned():
    """If this fails the new illustration changed. Restore it from git, or, if the scene changed on purpose,
    re-run `python -m dashboard.export_background` and update NEW_SHA256."""
    assert NEW_HTML.exists(), "docs/prize/dexguarddz_background.html is missing"
    assert hashlib.sha256(NEW_HTML.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == NEW_SHA256


def test_the_new_html_is_self_contained_and_offline():
    html = NEW_HTML.read_text(encoding="utf-8")
    assert "http://" not in html and "https://" not in html, "an external URL would break offline use"
    assert "googleapis" not in html and "cdn" not in html.lower().replace("dexguarddz", "")
    assert "<link" not in html and 'src="http' not in html
    assert "@import" not in html


def test_the_new_html_is_the_current_scene_with_the_new_name():
    from dashboard import export_background
    html = NEW_HTML.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert export_background.scene_code() in html, "the new file must embed the dashboard's current scene verbatim"
    assert "export default" not in html and "window.__dexguarddzMountScene = function" in html
    assert "DexGuardDz" in html and "dexai" not in html.lower(), "the old name must not appear in the new file"


def test_the_new_html_offers_the_three_states_and_the_controls():
    html = NEW_HTML.read_text(encoding="utf-8")
    assert "NORMAL" in html and "\u00c0 V\u00c9RIFIER" in html and "ATTAQUE D\u00c9TECT\u00c9E" in html
    assert "state     = normal | review | attack" in html and "detectors" in html
    for token in ('"1"', '"2"', '"3"', '"h"'):
        assert token in html, f"missing key handler {token}"
    assert "ILLUSTRATION ONLY" in html and "by hand" in html.lower()
