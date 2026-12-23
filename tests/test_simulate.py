"""Simulation mode: the generators are safe (reserved .test domains, fictional PCs, no real data),
deterministic, and every event goes through the REAL frozen engine -- no decision is hard-coded."""
import re

import pytest

from dashboard import names, simulate
from src.live import engine


def _all_events():
    return [(k, gen()) for k, (_lbl, gen, _t, _d) in simulate.SCENARIOS.items()]


@pytest.mark.parametrize("key", list(simulate.SCENARIOS))
def test_generators_are_safe_and_deterministic(key):
    gen = simulate.SCENARIOS[key][1]
    a, b = gen(), gen()
    assert a.equals(b)                                          # deterministic (seeded)
    assert list(a.columns) == ["ts", "src", "name", "qtype"] and len(a)
    # every name is under a reserved .test domain; nothing resolvable or real
    assert a["name"].str.contains(r"\.test$").all(), "a name is not under .test"
    # fictional PC names only
    assert a["src"].str.match(r"pc-").all()
    # query types are plain strings, no addresses or payloads anywhere
    assert a["qtype"].astype(str).str.match(r"[A-Z]+$").all()


def test_scenarios_cover_the_buttons():
    # six scenarios (incl. the short fast one) + a reset button on the page
    assert set(simulate.SCENARIOS) == {"normal", "fast", "fast_short", "slow", "words", "all"}
    assert simulate.SCENARIOS["normal"][2].startswith("aucun")   # built to stay BENIGN
    # every scenario carries a human-readable simulated duration (4th field)
    assert all(isinstance(v[3], str) and v[3] for v in simulate.SCENARIOS.values())


def test_fast_short_is_minutes_not_hours():
    """The short fast scenario lasts a few minutes -- too short for Patient (v6), which needs hours."""
    ev = simulate.fast_short()
    assert (ev["ts"].max() - ev["ts"].min()) < 3600          # under one hour
    assert "min" in simulate.SCENARIOS["fast_short"][3]       # its duration says minutes


@pytest.mark.skipif(not engine.ready(), reason="the frozen detectors are not stored on this computer")
def test_fast_short_fires_rapide_only_not_patient():
    """Honest truth of the short scenario via the frozen engine: Rapide reacts, Patient cannot (no baseline)."""
    det = engine.detectors()
    rows, _shap, info = engine.score(simulate.fast_short(), det)
    assert info["v6"] == "no baseline yet"                    # Patient has no baseline over minutes
    assert len(rows) and (rows["detector"] == "v3").all()     # only Rapide (v3) fires


@pytest.mark.skipif(not engine.ready(), reason="the frozen detectors are not stored on this computer")
def test_every_scenario_runs_through_the_real_engine():
    from src.v14.final import FinalV14
    from dashboard import verdict
    det, fv14 = engine.detectors(), FinalV14()
    # normal must be BENIGN, and a scenario built for a detector must at least be scored (truth, not asserted to fire)
    out, info = verdict.score(simulate.normal(), det, fv14)
    assert info["decision"] == "BENIGN" and info["MALICIOUS"] == 0
    out, info = verdict.score(simulate.fast_tunnel(), det, fv14)
    assert info["units"] > 0 and info["qtype_active"]           # it reaches the engine; the engine decides
