"""The live path of the dashboard scene: the query type is recorded, the scene shows the state NOW, tells the
detectors apart, says "apprentissage en cours" while the baseline is learned, and comes back to normal once
an attack is over. Synthetic .test traffic only; nothing is captured and the real data/live is never used."""
import json

import pandas as pd
import pytest

from dashboard import background, monitor, names, verdict
from src.live import engine, log, rehearse

R, D, P = names.RAPIDE, names.DEGUISEMENT, names.PATIENT


def levels(dets):
    return {d["name"]: d["level"] for d in dets}


def v14info(rap="—", deg="—", pat="—", active=True):
    units = pd.DataFrame({"host": ["src"], "domain": ["x.test"], "hour": [30.0], R: [rap], D: [deg], P: [pat],
                          "decision": ["MALICIOUS" if "alerte" in (rap, deg, pat) else "REVIEW" if "doute" in (rap, deg, pat) else "BENIGN"]})
    return verdict.info_of(units, active)


def status(now, learning=False, queries=100):
    return {"queries": queries, "learning": learning, "decisions": {"BENIGN": 5}, "now": now}


def test_learning_says_so_and_never_normal():
    counts, where, dets = monitor.live_scene(status({"per_detector": {"v3": {"BENIGN": 9}}, "v14": None}, learning=True))
    assert background.state_of(counts) == "LEARNING" and "dernière heure" in where
    assert levels(dets) == {R: "idle", D: "grey", P: "grey"}
    notes = {d["name"]: d["note"] for d in dets}
    assert notes[P] == "apprend ce qui est normal" and notes[D] == "après l'apprentissage"
    assert background.TITLES["LEARNING"] == "⏳ APPRENTISSAGE EN COURS" and background.VERDICT["LEARNING"] == "apprentissage en cours"


def test_rapide_can_alert_while_learning():
    counts, _, dets = monitor.live_scene(status({"per_detector": {"v3": {"MALICIOUS": 2, "BENIGN": 9}}, "v14": None}, learning=True))
    assert background.state_of(counts) == "ATTACK" and levels(dets) == {R: "red", D: "grey", P: "grey"}


def test_rapide_and_patient_are_told_apart():
    """The old live scene lit Rapide and Patient together from an aggregate. Per detector, only the one that fired."""
    _, _, dets = monitor.live_scene(status({"per_detector": {"v3": {"BENIGN": 9}, "v6": {"MALICIOUS": 1}}, "v14": None}))
    assert levels(dets) == {R: "idle", D: "grey", P: "red"}


@pytest.mark.parametrize("info, want, state", [
    (v14info(rap="alerte"), {R: "red", D: "idle", P: "idle"}, "ATTACK"),
    (v14info(deg="alerte"), {R: "idle", D: "red", P: "idle"}, "ATTACK"),
    (v14info(pat="alerte"), {R: "idle", D: "idle", P: "red"}, "ATTACK"),
    (v14info(pat="doute"), {R: "idle", D: "idle", P: "amber"}, "REVIEW"),
    (v14info(), {R: "idle", D: "idle", P: "idle"}, "SAFE"),
    (v14info(rap="alerte", deg="alerte", pat="alerte"), {R: "red", D: "red", P: "red"}, "ATTACK"),
])
def test_each_attack_type_lights_its_own_detector(info, want, state):
    counts, _, dets = monitor.live_scene(status({"per_detector": {}, "v14": info}))
    assert levels(dets) == want and background.state_of(counts) == state


def test_a_log_without_query_type_keeps_deguisement_grey_and_says_why():
    _, _, dets = monitor.live_scene(status({"per_detector": {}, "v14": v14info(active=False)}))
    d = {x["name"]: x for x in dets}
    assert d[D]["level"] == "grey" and d[D]["note"] == "pas possible sur ce trafic"


def test_a_status_from_the_older_scorer_still_works():
    counts, where, dets = monitor.live_scene({"decisions": {"REVIEW": 1, "BENIGN": 3}}, "pc")
    assert background.state_of(counts) == "REVIEW" and where == "journal en direct pc" and levels(dets)[D] == "grey"


def test_quiet_last_hour_is_normal_not_nothing_scored():
    counts, _, _ = monitor.live_scene(status({"per_detector": {}, "v14": None}))
    assert background.state_of(counts) == "SAFE"


def test_deguisement_units_become_one_incident_card():
    rec = [{"host": "pc", "domain": "words.test", "hour": h, D: "alerte"} for h in (29.0, 30.0)]   # v14 units are hourly
    found = monitor.deguisement_incidents(rec, [])
    assert len(found) == 1 and found[0]["alerts"] == {"qtype": 2} and names.shown("qtype") == D
    assert (found[0]["start_h"], found[0]["end_h"]) == (29.0, 31.0)
    assert monitor.deguisement_incidents(rec, [{"host": "pc", "domain": "words.test"}]) == []   # already a v3/v6 card
    why = monitor.incident_why(found[0])
    assert any(w.startswith(D) for w in why)


def test_the_live_root_can_point_at_a_throwaway_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(log, "LIVE", log.LIVE)          # restored after the test
    real = log.folder("pc")
    assert real == log.ROOT / "data" / "live" / "pc"
    log.use_root(tmp_path)
    assert log.folder("pc") == tmp_path.resolve() / "pc" and log.labels() == []


def test_the_rehearsal_never_writes_into_the_real_live_folder():
    for bad in (log.ROOT / "data" / "live", log.ROOT / "data" / "live" / "x", log.ROOT / "data"):
        with pytest.raises(SystemExit, match="refused"):
            rehearse.run(bad)


def test_the_rehearsal_traffic_is_synthetic():
    rows = [r for _, part in rehearse.chunks() for r in part]
    assert rows and all(n.endswith(".test") for _, n, _ in rows) and {q for *_, q in rows} == {"A", "TXT"}


@pytest.mark.skipif(not engine.ready(), reason="the frozen detectors are not stored on this computer")
def test_end_to_end_each_attack_lights_its_detector_then_the_scene_returns_to_normal(tmp_path):
    """The whole live path on a throw-away log: chunks written as the capture writes them, the real scorer,
    and the scene logic of the page. The engine decides; this pins what it decided."""
    if rehearse.watch.v14_model() is None:
        pytest.skip("the final system v14 is not stored on this computer")
    table = {r["checkpoint"]: r for r in rehearse.run(tmp_path, out=lambda s: None)}
    want = {
        "learning": ("LEARNING", "idle", "grey", "grey"),
        "normal": ("SAFE", "idle", "idle", "idle"),
        "rapide": ("ATTACK", "red", "idle", "amber"),      # Patient doubts the brand-new names for one hour; it never alerts
        "after-rapide": ("SAFE", "idle", "idle", "idle"),
        "deguisement": ("ATTACK", "idle", "red", "idle"),
        "after-deguisement": ("SAFE", "idle", "idle", "idle"),
        "patient-review": ("REVIEW", "idle", "idle", "amber"),
        "patient": ("ATTACK", "idle", "idle", "red"),
        "after-patient": ("SAFE", "idle", "idle", "idle"),
        "all": ("ATTACK", "red", "red", "red"),
        "after-all": ("SAFE", "idle", "idle", "idle"),
    }
    got = {k: (r["scene"], r[R], r[D], r[P]) for k, r in table.items()}
    assert got == want
    assert table["learning"]["learning"] and not table["normal"]["learning"]
    files = log.files(tmp_path / rehearse.LABEL)
    assert files and all(f.read_text(encoding="utf-8").splitlines()[0] == "ts,name,qtype" for f in files)
    decisions = json.loads((tmp_path / rehearse.LABEL / "decisions.json").read_text(encoding="utf-8"))
    assert {u["domain"] for u in decisions["deg_units"] if u[D] == "alerte"} == {"words.test"}


def test_the_scorer_waits_when_the_dashboard_is_reading_status(monkeypatch, tmp_path):
    """Windows refuses to replace a file another process is reading; the rehearsal hit it with the dashboard open."""
    from pathlib import Path
    from src.live import watch
    real, calls = Path.replace, []

    def busy(self, target):
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError("in use")
        return real(self, target)

    monkeypatch.setattr(Path, "replace", busy)
    monkeypatch.setattr(watch.time, "sleep", lambda s: None)
    watch.write(tmp_path / "status.json", {"ok": 1})
    assert len(calls) == 3 and json.loads((tmp_path / "status.json").read_text(encoding="utf-8")) == {"ok": 1}
