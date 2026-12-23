"""The scene behind the dashboard: which state it shows, and what it must never show. The drawing itself is checked in a browser."""
import json
import random
import re
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import background, monitor, names
from src.live import engine

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "dashboard" / "assets" / "network_bg.js").read_text(encoding="utf-8")


@pytest.fixture
def shown(monkeypatch):
    """Every state shown: the badge of the page, and the scene must agree with it."""
    sent = []
    monkeypatch.setattr(background.ui, "state_badge", lambda state, title, note: sent.append({"state": state, "title": title, "note": note}))

    def scene(data, **k):
        assert data["state"] == sent[-1]["state"]
    monkeypatch.setattr(background, "_scene", scene)
    return sent


def app():
    """The badge, the full-page scene and the DEMO switch belong to "Mode expert"; the simple pages draw one scene in the page."""
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=120).run()
    at.sidebar.toggle[0].set_value(True).run()
    assert not at.exception
    return at


@pytest.mark.parametrize("counts,state", [({"MALICIOUS": 1, "REVIEW": 9, "BENIGN": 99}, "ATTACK"), ({"REVIEW": 1, "BENIGN": 99}, "REVIEW"),
                                          ({"MALICIOUS": 0, "REVIEW": 0, "BENIGN": 5}, "SAFE"), ({"BENIGN": 5}, "SAFE"), ({}, "NONE"), (None, "NONE"), ({"BENIGN": 0}, "NONE")])
def test_the_worst_decision_wins_and_no_data_is_not_safe(counts, state):
    m = background.message("Off", counts, "x")
    assert m["state"] == state and "DÉMO" not in m["title"]
    assert ("NORMAL" in m["title"]) == (state == "SAFE")        # French state word for the SAFE state


def test_a_review_is_never_called_an_alert_and_nothing_is_called_blocked():
    assert "ce n'est pas une alerte" in background.message(None, {"REVIEW": 1}, "x")["note"]
    assert "alerte donnée, rien n'est bloqué" in background.message(None, {"MALICIOUS": 1}, "x")["note"]
    drawn = [x for x in JS.split('"')[1::2]]
    assert "▲ alerte" in drawn and not [x for x in drawn if "blocked" in x.lower()]   # the firewall "ne bloque pas"; no detector claims to block


def test_the_recorded_demonstration_sets_the_state_on_every_page(shown):
    at = app()
    for page in at.sidebar.radio[0].options:
        if page in monitor.SIM_PAGES:
            continue                                        # the Simulation page follows its own scenario, not the recorded demo
        at.sidebar.radio[0].set_value(page).run()
        assert not at.exception and shown[-1]["state"] == "ATTACK" and "pas en direct" in shown[-1]["note"]


def test_the_simulation_page_scene_follows_its_scenario_not_the_demo(shown):
    at = app()
    at.sidebar.radio[0].set_value(monitor.SIM_PAGES[1]).run()   # nothing run yet: no decision, not the demo attack
    assert not at.exception and shown[-1]["state"] == "NONE" and "simulation" in shown[-1]["note"]


@pytest.mark.parametrize("name,state", background.DEMO.items())
def test_the_demo_switch_is_labelled_and_changes_no_number(shown, name, state):
    at = app()
    before = [m.value for m in at.main.markdown]
    at.sidebar.segmented_control[0].set_value(name).run()
    assert shown[-1]["state"] == state and shown[-1]["title"].startswith("DÉMO : ") and "pas de vraies décisions" in shown[-1]["note"]
    assert any("La DÉMO est active" in c.value for c in at.sidebar.caption) and [m.value for m in at.main.markdown] == before
    at.sidebar.segmented_control[0].set_value("Off").run()
    assert "DÉMO" not in shown[-1]["title"]


def test_the_state_follows_the_chosen_live_log(shown, monkeypatch, tmp_path):
    from src.live import log
    for label, d in (("a", {"BENIGN": 3}), ("b", {"REVIEW": 1, "BENIGN": 3})):
        (tmp_path / label).mkdir()
        (tmp_path / label / "status.json").write_text(json.dumps({"decisions": d}), encoding="utf-8")
    monkeypatch.setattr(log, "labels", lambda *a: ["a", "b"])
    monkeypatch.setattr(log, "folder", lambda label, *a: tmp_path / label)
    state = {"source": monitor.LIVE}
    monkeypatch.setattr(monitor.st, "session_state", state)
    assert background.state_of(monitor.latest()[0]) == "SAFE"
    state["label"] = "b"
    assert background.state_of(monitor.latest()[0]) == "REVIEW" and monitor.latest()[1] == "journal en direct b"
    monkeypatch.setattr(log, "labels", lambda *a: [])
    state.pop("label")
    assert background.state_of(monitor.latest()[0]) == "NONE"


def test_the_layer_cannot_take_clicks_or_run_text_from_outside():
    assert JS.count("pointer-events:none") >= 2 and "prefers-reduced-motion" in JS and "document.hidden" in JS
    assert not [x for x in ("innerHTML", "eval(", "fetch(", "XMLHttpRequest", "import(", "WebSocket") if x in JS]


def test_the_scene_tells_the_dry_run_story():
    drawn = JS.split('"')[1::2]
    # PCs -> ordinary firewall (lets DNS through, never blocks) -> Gardien DEXAI frame with three detectors -> Internet or attacker
    assert {"Gardien DEXAI", "Firewall", "laisse tout passer · ne bloque pas", "Internet", "attaquant",
            "PC infecté", "▲ alerte", "◆ à vérifier", "inactif"} <= set(drawn)
    # why a detector is grey comes from the real data (no query type, or a baseline still being learned)
    assert "d.note ||" in JS and "pas possible sur ce trafic" in (ROOT / "dashboard" / "monitor.py").read_text(encoding="utf-8")
    assert "firewall" in JS and "blocks nothing" not in JS        # the firewall is the ordinary network firewall, separate from DEXAI; nothing claims to block
    assert "Under attack" not in JS and "keydown" not in JS       # the badge is a part of the page, and the scene has no controls
    used = set(re.findall(r"\bcol\.(\w+)", JS))
    assert used <= set(background.COLOURS), "a colour is missing"


def test_the_red_path_starts_at_the_red_pc_and_forks_through_each_detector_that_fired():
    # one trunk from the infected PC (hosts[0], the one drawn red) to the firewall, then one branch per fired detector to the attacker
    assert "const victimPath = hosts[0].path" in JS and "const hosts = [{ p: xy(0.05, 0.47) }]" in JS
    assert "[...N.victimPath, curve(N.dns, N.gate, 0.03)]" in JS
    assert "fired.map((i) => route(...trunk, curve(N.gate, N.dets[i].p), curve(N.dets[i].p, N.exitNode)))" in JS


def test_the_demo_says_why_deguisement_waits(monkeypatch):
    monkeypatch.setattr(monitor.st, "session_state", {"source": monitor.DEMO, "page": "Accueil"})
    dets = {d["name"]: d for d in monitor.latest()[2]}
    assert dets[names.DEGUISEMENT]["level"] == "grey" and dets[names.DEGUISEMENT]["note"] == "non testé dans cette démo"


def test_the_dimmed_pages_have_one_light_layer_and_the_firewall_label_stands_below_the_wall():
    assert 'ctx.fillStyle = "rgba(0,0,0,0.10)"' in JS and "lens" not in JS            # ONE black layer at 10%, no other dimming
    assert 'words("Firewall", N.fwX, N.fwBot + px + 6' in JS                          # below the foot of the wall, never on the bricks


def test_live_without_a_log_shows_three_inactive_detectors_and_no_traffic(monkeypatch, tmp_path):
    from src.live import log
    monkeypatch.setattr(log, "labels", lambda *a: [])
    monkeypatch.setattr(monitor.st, "session_state", {"source": monitor.LIVE, "page": "Accueil"})
    counts, where, dets = monitor.latest()
    assert counts is None and [d["level"] for d in dets] == ["grey"] * 3 and not any(d.get("note") for d in dets)   # drawn "inactif"
    assert "if (!quiet) N.flow.forEach" in JS                                         # every detector grey: no moving dots


def test_the_badge_speaks_plain_french():
    for counts in ({"MALICIOUS": 1}, {"REVIEW": 1}, {"BENIGN": 1}, {"LEARNING": 1}, None):
        note = background.message(None, counts, "enregistrement, pas en direct")["note"]
        assert not [w for w in ("alert raised", "nothing", "unsure", "no alert", "scored", "live log", "baseline") if w in note], note


def test_one_scene_on_every_page_full_or_dimmed(monkeypatch):
    sent = []
    monkeypatch.setattr(background, "_scene", lambda data, **k: sent.append(data["mode"]))
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=120).run()
    for page in ("Simulation", "Aide"):
        at.sidebar.radio[0].set_value(page).run()
    at.sidebar.toggle[0].set_value(True).run()
    at.sidebar.radio[0].set_value("Results").run()
    assert not at.exception and sent[0] == "full" and "full" in sent and sent[-1] == "dim" and "dim" in sent


def stale(monkeypatch):
    """A server that was started before latest() existed keeps the old module in memory."""
    monkeypatch.delattr(monitor, "latest")


def broken(monkeypatch):
    def fail():
        raise ValueError("half a file")
    monkeypatch.setattr(monitor, "latest", fail)


def empty(monkeypatch):
    monkeypatch.setattr(monitor, "latest", lambda: (None, "live log", None))


@pytest.mark.parametrize("lookup", [stale, broken, empty])
@pytest.mark.parametrize("name", ["Off", *background.DEMO])
def test_the_sidebar_never_shows_an_error_when_the_lookup_fails(shown, monkeypatch, lookup, name):
    lookup(monkeypatch)
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=120).run()
    at.sidebar.toggle[0].set_value(True).run()
    at.sidebar.segmented_control[0].set_value(name).run()
    assert not at.exception and at.sidebar.radio[0].options
    assert shown[-1]["state"] == background.DEMO.get(name, "NONE")
    assert ("AUCUNE DÉCISION" in shown[-1]["title"]) == (name == "Off")


@pytest.mark.parametrize("name", ["Off", *background.DEMO])
def test_the_real_component_is_mounted_without_an_error(name):
    at = app()
    at.sidebar.segmented_control[0].set_value(name).run()
    assert not at.exception


def traffic(review=False):
    """SYNTHETIC CSV of 30 hours of ordinary names from one PC. With review: many different names under one domain, in the last hour only."""
    rows = [(3600 * h + 60 * m + 7 * k, f"{n}.example.com") for h in range(30) for m in range(0, 60, 6) for k, n in enumerate(("www", "mail", "cdn"))]
    rows += [(3600 * h + 30 + 4 * q, "www.example.org") for h in range(30) for q in range(6)]
    if review:
        w = "river stone maple cloud paper green table light north winter garden silver bridge candle forest".split()
        rows += [(29 * 3600 + 70 * i + 35, f"{w[i % 15]}-{w[(7 * i + i // 15) % 15]}{i}.example.net") for i in range(45)]
    random.Random(1).shuffle(rows)
    return "ts,src,name\n" + "\n".join(f"{t},pc-1,{n}" for t, n in rows)


def test_demo_off_the_recorded_demonstration_is_an_attack(shown):
    at = app()
    assert at.sidebar.segmented_control[0].value == "Off"
    assert shown[-1]["state"] == "ATTACK"


@pytest.mark.skipif(not engine.ready(), reason="the frozen detectors are not stored on this computer")
@pytest.mark.parametrize("review,state,title", [(False, "SAFE", "● NORMAL"), (True, "REVIEW", "◆ À VÉRIFIER")])
def test_demo_off_an_uploaded_file_sets_the_state(shown, review, state, title):
    """Through the real upload control and the real frozen detectors."""
    at = app()
    at.sidebar.radio[0].set_value("Live Monitor").run()
    next(r for r in at.main.radio if r.label == "Traffic").set_value(monitor.UPLOAD).run()
    assert shown[-1]["state"] == "NONE"                          # nothing is uploaded yet: not SAFE
    at.file_uploader[0].upload("traffic.csv", traffic(review).encode()).run()
    next(b for b in at.button if b.label == "Analyse").click().run()
    assert not at.exception
    n = at.session_state["upload"]["decisions"]
    assert sum(d.get("BENIGN", 0) for d in n.values()) and not sum(d.get("MALICIOUS", 0) for d in n.values())
    assert bool(sum(d.get("REVIEW", 0) for d in n.values())) == review
    assert (shown[-1]["state"], shown[-1]["title"]) == (state, title) and "fichier envoyé" in shown[-1]["note"]
    at.sidebar.radio[0].set_value("Overview").run()              # and it stays on the other pages
    assert shown[-1]["state"] == state


@pytest.mark.parametrize("decisions,state", [({"v3": {"BENIGN": 4}, "v6": {"BENIGN": 2}}, "SAFE"), ({"v3": {"BENIGN": 4}, "v6": {"REVIEW": 1}}, "REVIEW"),
                                             ({"v3": {"REVIEW": 4}, "v6": {"MALICIOUS": 1}}, "ATTACK"), ({}, "NONE")])
def test_both_detectors_count_for_the_state(monkeypatch, decisions, state):
    monkeypatch.setattr(monitor.st, "session_state", {"source": monitor.UPLOAD, "upload": {"decisions": decisions}})
    assert background.state_of(background.current()[0]) == state


def test_the_overview_explains_the_background(shown):
    at = app()
    at.sidebar.radio[0].set_value("Overview").run()
    assert any("Background colour follows the latest decisions" in m.value for m in at.main.markdown)
