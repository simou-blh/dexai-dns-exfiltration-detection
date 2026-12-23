"""The standalone background illustration (docs/prize/dexai_background.html) must stay in step with the
dashboard scene it is generated from, and must be truly self-contained (works offline, no network)."""
from pathlib import Path

from dashboard import export_background as ex

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "docs" / "prize" / "dexai_background.html"


def test_committed_html_matches_the_exporter():
    """If this fails, run `python -m dashboard.export_background` and commit the result."""
    assert HTML.exists(), "docs/prize/dexai_background.html is missing; run the exporter"
    assert HTML.read_text(encoding="utf-8") == ex.build_html(), \
        "dexai_background.html is stale; re-run `python -m dashboard.export_background`"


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
    assert "function firewall(g, x, yTop, yBot" in html and "Gardien DEXAI" in scene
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
