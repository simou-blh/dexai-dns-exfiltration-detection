"""Detector v9: one burst is REVIEW, a repeated one MALICIOUS, v3 and v6 are never lowered (docs/v9_plan.md). SYNTHETIC data only."""
import ast
from itertools import product
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.v7.folds import NONE
from src.v9 import core
from src.v9.select import choose

ROOT = Path(__file__).resolve().parents[1]


def slow_number(group, window):
    """The rule of the plan, one window at a time."""
    out, last = [], {}
    for g, w in zip(group, window):
        if g not in last or w - last[g][0] - 1 > core.MEMORY:
            n = 1
        else:
            n = last[g][1] + (w - last[g][0] - 1 >= core.QUIET)
        last[g] = (w, n)
        out.append(n)
    return out


def test_burst_numbers_match_the_rule_written_as_a_loop():
    rng = np.random.default_rng(0)
    for scale in (3, 30, 200):
        x = pd.DataFrame({"g": rng.integers(5, size=400), "w": rng.integers(400 * scale // 10, size=400)}).drop_duplicates().sort_values(["g", "w"])
        assert core.number(x["g"], x["w"]).tolist() == slow_number(x["g"], x["w"])


@pytest.mark.parametrize("windows, expected", [
    ([10, 11], [1, 1]),                                          # a burst over a window border is one burst
    ([10, 13], [1, 1]),                                          # 20 quiet minutes: still the same one
    ([10, 14], [1, 2]),                                          # 30 quiet minutes: a second one
    ([10, 155], [1, 2]), ([10, 156], [1, 1]),                    # 24 hours of memory
    ([10, 20, 21, 30], [1, 2, 2, 3])])
def test_what_is_one_burst(windows, expected):
    assert core.number(np.zeros(len(windows), int), np.array(windows)).tolist() == expected


def test_other_sources_and_domains_do_not_add_up():
    assert core.number(np.arange(6), np.arange(6) * 10).tolist() == [1] * 6
    assert core.number([], []).tolist() == []


def test_one_burst_is_review_and_never_lowers_v3_or_v6():
    assert core.levels(np.array([0, 1, 2, 5])).tolist() == [core.NO, core.WEAK, core.ALERT, core.ALERT]
    rank = {core.BENIGN: 0, core.REVIEW: 1, core.MALICIOUS: 2}
    L3 = (core.NO, core.WEAK, core.ALERT)
    x = np.array(list(product(L3, L3, (0, 1, 2))))
    old, new = core.decide(x[:, 0], x[:, 1]), core.decide(x[:, 0], x[:, 1], core.levels(x[:, 2]))
    assert all(rank[b] >= rank[a] for a, b in zip(old, new))
    assert (new[(old == core.BENIGN) & (x[:, 2] == 1)] == core.REVIEW).all() and (new[x[:, 2] == 2] == core.MALICIOUS).all()


def test_the_limit_of_the_source_and_the_floor_both_count():
    assert core.is_burst([11, 12, 40, 41], 40, 12).tolist() == [False, False, False, True]
    assert core.is_burst([11, 12], -1, 12).tolist() == [False, True]
    assert len({core.label(c) for c in core.CONFIGS}) == len(core.CONFIGS)


def frame(rows):
    return pd.DataFrame([{"net": n, "held_tool": NONE, "method": m, "units": 1000, "source_days": 10.0, "malicious": f, "review": r} for n, m, f, r in rows])


def test_choice_puts_false_alarms_before_reviews_before_detection():
    t = pd.DataFrame([{"net": n, "held_tool": "det", "method": m, "set": "recorded", "tool": "det", "cell": "recorded", "tunnels": 10, "malicious": 0, "review": r}
                      for n in "xy" for m, r in (("v3+v6", 0), (0, 3), (1, 6), (2, 9))])
    b = [("x", "v3+v6", 5, 0), ("x", 0, 5, 10), ("x", 1, 6, 49), ("x", 2, 7, 0), ("y", "v3+v6", 0, 80), ("y", 0, 0, 80), ("y", 1, 0, 90), ("y", 2, 0, 80)]
    c = choose(frame(b), t)
    assert c["config"] == 1 and c["review_limit_impossible_in"] == ["y"] and c["passed"]
    b[2] = ("x", 1, 6, 50)                                       # 5 per day is not under 5
    assert choose(frame(b), t)["config"] == 0


def test_v9_never_names_the_capture_or_an_address_and_has_new_seeds():
    for f in (ROOT / "src/v9").glob("*.py"):
        s = {n.value for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not any("own_capture" in x or x in ("queries.csv", "dst", "dst_ip", "ip_dst") for x in s), f.name
    from src.data.build_v7_tables import REPLAY, SEEDS
    from src.v7 import bursts
    from src.v8 import encoded
    from src.v9 import tables
    old = {REPLAY["dev"], REPLAY["outer"], *SEEDS["dev"], *SEEDS["outer"], bursts.OWN_SEED, 61, 2041, 2042}
    assert (encoded.OUTER_REPLAY, encoded.OUTER_SEEDS) == (61, (2041, 2042)) and not old & {tables.OUTER_REPLAY, *tables.OUTER_SEEDS}


def test_only_candidates_that_passed_the_checks_are_used():
    import json
    from src.v9.checks import CHECKS, passed
    from src.v9.select import SELECTION
    if not (CHECKS.exists() and SELECTION.exists()):
        pytest.skip("not run yet")
    s = json.loads(SELECTION.read_text(encoding="utf-8"))
    assert {s["final"]["config"], *(c["config"] for o in s["outer"].values() for c in o.values())} <= passed()


class Letters:
    """Stand-in for a v3 name model: names with many digits look encoded."""

    @staticmethod
    def score_names(subs, static=None):
        return np.array([sum(c.isdigit() for c in s) >= 8 for s in subs], float)


def test_the_final_detector_gives_review_then_malicious(monkeypatch):
    from src.v6.core import RULES
    from src.v8 import final as v8_final
    from src.v9.final import FinalV9
    monkeypatch.setattr(v8_final, "run_v3", lambda ev, t0, models: (pd.DataFrame(columns=["host", "domain", "start", "votes"]), None))
    rng = np.random.default_rng(0)

    def burst(hour, domain):
        return pd.DataFrame({"ts": hour * 3600 + 600 + np.arange(40) * 12.0, "src": 0, "name": [f"{rng.integers(10**11, 10**12)}.{domain}" for _ in range(40)]})
    ev = pd.concat([burst(30, "two.com"), burst(33, "two.com"), burst(31, "one.com"), pd.DataFrame({"ts": np.arange(40) * 3600.0, "src": 0, "name": "www.example.net"})])
    ev = ev.sort_values("ts", kind="stable").reset_index(drop=True)
    det = {"v3": [Letters()] * 5, "rule": next(iter(RULES.values())) if isinstance(RULES, dict) else RULES[0], "whitelist": frozenset()}
    nine = FinalV9({"cutoff": 0.9, "length": 600, "new": True, "own": False, "floor": 12})
    u, L, _, _ = nine.levels(ev, 0.0, det, baseline=np.arange(24))
    got = {(r.name, r.hour): x for r, x in zip(u[["name", "hour"]].rename(columns={"name": "domain"}).assign(name=u["name"]).itertuples(index=False), L[:, 2]) if x}
    assert got == {("two.com", 30): core.WEAK, ("two.com", 33): core.ALERT, ("one.com", 31): core.WEAK}


def test_own_scoring_waits_for_the_freeze_and_for_v8(monkeypatch, tmp_path):
    from src.v9 import own
    protocol = tmp_path / "p.md"
    protocol.write_text("## 6. Frozen files of v9\nNot frozen yet.\n", encoding="utf-8")
    monkeypatch.setattr(own, "PROTOCOL", protocol)
    with pytest.raises(SystemExit, match="not frozen"):
        own.main(False)
    monkeypatch.setattr(own, "frozen", lambda: {"src/v9/core.py": "x"})
    monkeypatch.setattr(own, "check_frozen", lambda ids: [])
    monkeypatch.setattr(own, "PATHS", {"v9": tmp_path / "a.csv"})
    monkeypatch.setattr(own.v7_own, "committed", lambda p: "v8" not in Path(p).name)
    with pytest.raises(SystemExit, match="then v8 first"):
        own.main(False)
    (tmp_path / "a.csv").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit, match="already scored"):
        own.main(False)
