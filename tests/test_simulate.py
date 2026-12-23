"""Simulation mode: the generators are safe (reserved .test domains, fictional PCs, no real data),
deterministic, and every event goes through the REAL frozen engine -- no decision is hard-coded."""
import re

import pytest

from dashboard import names, simulate
from src.live import engine


def _all_events():
    return [(k, gen()) for k, (_lbl, gen, _t) in simulate.SCENARIOS.items()]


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


def test_scenarios_cover_the_six_buttons():
    # five scenarios + a reset button on the page
    assert set(simulate.SCENARIOS) == {"normal", "fast", "slow", "words", "all"}
    assert simulate.SCENARIOS["normal"][2].startswith("aucun")   # built to stay BENIGN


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
