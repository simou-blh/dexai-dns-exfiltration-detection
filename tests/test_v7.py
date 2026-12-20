"""Detector v7: windows, bursts, conformal limits, combination, selection (docs/v7_plan.md). SYNTHETIC data only."""
import ast
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.data.build_v7_tables import rhythm, tables, windows
from src.v7 import bursts, core
from src.v7.bench import detection, v3_fold
from src.v7.folds import NONE, folds_tool, nets_without
from src.v7.select import choose

ROOT = Path(__file__).resolve().parents[1]


def events(seed=0, n=3000):
    rng = np.random.default_rng(seed)
    return np.sort(rng.uniform(0, 90_000, n)), rng.integers(2, size=n), rng.integers(3, size=n), rng.integers(400, size=n)


def test_windows_match_a_slow_count():
    ts, src, dom, name = events()
    w, pairs = windows(ts, src, dom, name, 600)
    assert len(w) > 50 and (w["n_queries"] >= 5).all()
    for i in np.random.default_rng(1).choice(len(w), 25, replace=False):
        r = w.iloc[i]
        m = (src == r.src) & (dom == r.domain) & (ts >= r.start * 3600 - 1e-6) & (ts < r.start * 3600 + 600 - 1e-6)
        first = {x: ts[m & (name == x)].min() for x in np.unique(name[m])}
        new = sum(not ((name == x) & (ts < t) & (ts >= t - 86_400)).any() for x, t in first.items())
        assert (m.sum(), len(first), new) == (r.n_queries, r.n_unique, r.n_new)
        assert set(pairs.loc[pairs["window"] == i, "name"]) == set(first)


def test_a_tunnel_does_not_see_the_names_of_another_tunnel():
    t = np.arange(20) * 10.0
    names = np.array([f"x{i}.a.test" for i in range(20)], dtype=object)
    alone = tables(t, np.zeros(20, int), names, np.zeros(20, int))["windows"]
    both = tables(np.r_[t, t + 4000], np.repeat([0, 1], 20), np.r_[names, names], np.zeros(40, int))["windows"]
    for x in (alone, both[both["src"] == 1]):
        assert x.loc[x["length"] == 600, "n_new"].tolist() == [20]


def test_rhythm_tells_a_beat_from_chance():
    rng = np.random.default_rng(3)
    ts = np.r_[np.arange(300) * 60.0, np.cumsum(rng.exponential(60, 300))]
    r = rhythm(ts, np.repeat([0, 1], 300), np.zeros(600, int)).groupby("src")["gap_sd_6h"].median()
    assert core.beat(r[0]) > 0.95 and core.beat(r[1]) < 0.3 and core.beat(np.nan) == 0


def test_bursts_are_short_and_repeatable():
    a, b = ([x[2:] for x in bursts.word_bursts(5, 1)] for _ in range(2))
    assert all(np.array_equal(x[0], y[0]) and (x[1] == y[1]).all() for x, y in zip(a, b))
    for cell, _, t, sub in bursts.word_bursts(5, 1):
        assert len(t) == len(sub) and len(np.unique(t // 3600)) <= 2 * cell["per_day"] and (np.diff(t) >= 0).all()
    assert len({bursts.DEV_SEED, bursts.OUTER_SEED, bursts.OWN_SEED}) == 3


def test_conformal_budget_holds_and_the_worst_network_counts():
    rng = np.random.default_rng(1)
    c = core.Conformal({"a": rng.normal(size=20_000), "b": rng.normal(size=30_000)})
    assert (c(rng.normal(size=200_000)) <= 0.005).mean() < 0.0065
    assert core.Conformal({"a": np.zeros(999), "b": np.full(999, 5.0)})([3.0])[0] == 1.0
    assert core.Conformal({"a": np.zeros(999)})([1.0, -np.inf]).tolist() == [0.001, 1.0]


@pytest.mark.parametrize("layers, seen, expected", [
    ([2, 0, 0], [1, 0, 0], "MMM"),                               # nobody else could look
    ([2, 0, 0], [1, 1, 1], "MRR"),                               # everybody else says no
    ([2, 2, 0], [1, 1, 1], "MMR"),                               # two against one
    ([2, 1, 1], [1, 1, 1], "MMM"),                               # nobody says no
    ([0, 1, 0], [1, 1, 1], "RRR"),
    ([0, 0, 0], [1, 1, 1], "BBB")])
def test_disagreement_becomes_review(layers, seen, expected):
    got = [core.combine([layers], [seen], how)[0] for how in core.COMBINE]
    assert "".join(x[0] for x in got) == expected


def test_folds_never_contain_the_judged_or_held_out_network():
    for n in ("CIC", "UFU", "Tu", "GraphTunnel"):
        for o in ("CIC", "UFU", "Tu", "GraphTunnel"):
            nets = nets_without(v3_fold(n, o))
            assert n not in nets and (n != "GraphTunnel" or o not in nets)
    assert folds_tool("tuns") == NONE and folds_tool("iodine") == "iodine"


def test_choice_respects_the_margin_and_ignores_the_held_out_tool():
    b = pd.DataFrame([{"net": "x", "held_tool": NONE, "method": m, "units": 1000, "malicious": f, "review": 0} for m, f in ((0, 5), (1, 5), (2, 20))])
    t = pd.DataFrame([{"net": "x", "held_tool": k, "method": m, "set": "recorded", "tool": k, "cell": "recorded", "tunnels": 10, "malicious": a, "review": 0}
                      for m, k, a in ((0, "iodine", 10), (0, "det", 0), (1, "iodine", 0), (1, "det", 9), (2, "iodine", 10), (2, "det", 10))])
    assert choose(b, t)["config"] == 0 and choose(b, t, "iodine")["config"] == 1
    assert detection(t)["malicious"].round(2).tolist() == [0.5, 0.45, 1.0]


def test_v7_uses_only_features_that_passed_and_never_opens_the_capture():
    x = pd.read_csv(ROOT / "results/tables/v7_checks.csv").set_index(["feature", "per"])["result"]
    assert x["log_new", f"{core.LENGTH // 60} min"] == "passes" and x["rhythm_6h", "6 h"] == "passes"
    for f in [*(ROOT / "src/v7").glob("*.py"), ROOT / "src/data/build_v7_tables.py", ROOT / "src/data/build_v7_records.py"]:
        if f.name != "own.py":                                   # the scoring of the blind test, run once, later
            names = {n.value for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
            assert not any("own_capture" in s or s == "queries.csv" for s in names), f.name


def test_own_tunnels_lie_in_recorded_hours_after_the_baseline():
    from src.v7 import own
    hours = np.r_[0:30, 40:60]                                   # 50 recorded hours with a gap
    ev = pd.DataFrame({"ts": 1e9 + np.repeat(hours, 3) * 3600.0 + np.tile([0.0, 5.0, 3599.0], len(hours)), "src": 0, "name": "a.example.com"})
    t, cells = own.injected(ev)
    h = np.unique((t["ts"] - ev["ts"].min()) // 3600)
    assert set(h) <= set(hours[24:]) and len(cells) == 300 + 240 and cells["id"].is_unique
    assert t["name"].str.endswith(".test").all() and set(t["id"]) == set(cells["id"])


def test_own_scoring_needs_frozen_files_and_the_first_test(monkeypatch, tmp_path):
    from src.v7 import own
    protocol = tmp_path / "p.md"
    protocol.write_text("## 5. Frozen files of v7\nnothing yet\n", encoding="utf-8")
    monkeypatch.setattr(own, "PROTOCOL", protocol)
    with pytest.raises(SystemExit, match="not frozen"):
        own.main(False)
    monkeypatch.setattr(own, "frozen", lambda: {"src/v7/core.py": "x"})
    monkeypatch.setattr(own, "check_frozen", lambda ids: [])
    monkeypatch.setattr(own, "PATHS", {"v7": tmp_path / "a.csv"})
    monkeypatch.setattr(own, "committed", lambda p: False)
    with pytest.raises(SystemExit, match="score v3, v5 and v6 first"):
        own.main(False)
    (tmp_path / "a.csv").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit, match="already scored"):
        own.main(False)


def test_the_outer_tunnels_never_train():
    from src.v7.folds import folder
    if not (folder() / "tunnels_outer" / "votes.parquet").exists():
        pytest.skip("the tables are not in the repository")
    from src.v7.bench import Bench
    S = ("UFU", "Tu")
    a, b = (Bench(p).limits("count and rhythm", S, "iodine")[0][-1] for p in ("dev", "outer"))
    assert np.array_equal(a.coef_, b.coef_) and np.array_equal(a.intercept_, b.intercept_)
