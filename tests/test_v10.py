"""Detector v10: structure of the names of one window, additive to v3 and v6 (docs/v10_plan.md). SYNTHETIC data only."""
import ast
from itertools import product
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.v7.folds import NONE
from src.v10 import core
from src.v10.select import choose
from src.v10.tables import structure, whole

ROOT = Path(__file__).resolve().parents[1]
RNG = np.random.default_rng(0)


def random_name(size, letters="abcdefghijklmnopqrstuvwxyz234567"):
    return "".join(RNG.choice(list(letters), size))


def test_names_are_whole_and_the_registered_domain_is_not_part_of_them():
    assert whole("x" * 60 + ".y.co.uk") == ("x" * 60, "y.co.uk")
    assert whole("b.com") == ("", "b.com") and whole("a.b.com.") == ("a", "b.com") and whole("localhost")[1] == "-"
    assert whole("host-") == ("host-", "-") and whole("www.-") == ("www", "-")


def test_features_lie_between_0_and_1():
    for names in (["www", "a", "", "1.2.3", "-", "a_b", "xn--p1ai", "é.ü", "99999999999999999999"], [""] * 9, ["1"] * 8, [random_name(50) for _ in range(30)]):
        x = core.structure(names)
        assert list(x) == core.STRUCTURE and all(0 <= v <= 1 for v in x.values())


def test_each_feature_sees_its_own_pattern():
    chunks = core.structure([random_name(30) for _ in range(40)])
    sizes = core.structure([random_name(k) for k in range(1, 64)])                 # one name of every length: a wildcard test
    words = core.structure(["www", "news", "mail", "developer", "img", "login", "static", "maps"])
    template = core.structure([f"{1000 + 7 * k}-{RNG.integers(10**4, 10**5)}.id-123.down" for k in range(20)])
    assert chunks["length_same"] == 1 and sizes["length_same"] < 0.1
    assert chunks["alphabet"] > 0.95 > words["alphabet"]
    assert template["counter"] == 1 and template["shape_same"] == 1 and template["shared"] > 0.5
    assert chunks["counter"] < 0.6 and words["counter"] == 0


def test_the_counter_needs_an_order_and_falls_count_too():
    up = [f"a{k}" for k in range(20)]
    assert core.counter(up) == core.counter(up[::-1]) == 1.0
    assert core.counter([up[k] for k in RNG.permutation(20)]) < 0.7


def test_structure_does_not_grow_with_length():
    short, long = (core.structure([random_name(k) for _ in range(60)]) for k in (16, 48))
    assert all(abs(short[f] - long[f]) < 0.12 for f in core.STRUCTURE if f != "counter")      # by chance only, for random names


def test_windows_do_not_mix_sources_or_domains_and_need_8_names():
    rows = [(60.0 * 0 + k, src, f"{random_name(12)}.{dom}") for src, dom, n in ((0, "a.com", 9), (0, "b.com", 7), (1, "a.com", 12)) for k in range(n)]
    ts, src, name = zip(*sorted(rows))
    w, x = structure(ts, src, name)
    assert len(w) == 3 and w.loc[x.index, "n_unique"].tolist() == [9, 12] and (x["length_same"] == 1).all()


@pytest.mark.parametrize("kind", ["regression", "trees"])
def test_the_model_never_lowers_its_score_when_a_feature_rises(kind):
    X = RNG.random((600, 4))
    y = (X[:, 0] - X[:, 1] + 0.3 * RNG.random(600) > 0.2).astype(int)               # the second feature points the wrong way
    m, a = core.MODELS[kind]().fit(X, y, np.ones(600)), RNG.random((200, 4))
    for c in range(4):
        b = a.copy()
        b[:, c] += 0.3
        assert (m.score(b) >= m.score(a) - 1e-9).all()


def test_limits_hold_in_every_network():
    parts = {"x": np.r_[RNG.random(999), 2.0], "y": np.full(10, -np.inf)}
    assert (parts["x"] >= core.limit(parts, 0.0)).sum() == 0 and (parts["x"] >= core.limit(parts, 0.001)).sum() == 1
    assert core.levels(np.array([-np.inf, 0.5, 0.8, 2.0]), 1.0, 0.7).tolist() == [core.NO, core.NO, core.WEAK, core.ALERT]
    assert core.levels(np.array([0.8]), 0.7, 0.9).tolist() == [core.ALERT]           # the limit of REVIEW never lies above the other


def test_a_limit_that_cannot_be_measured_silences_the_layer():
    a = core.limit({"x": np.full(5, np.inf), "y": RNG.random(50)}, 0.0005)
    assert (core.levels(np.array([0.0, 1.0, 1e300]), a, core.limit({"x": np.full(5, np.inf)}, 0.005)) == core.NO).all()


def test_additive_never_lowers_v3_or_v6():
    L = np.array(list(product((core.NO, core.WEAK, core.ALERT), repeat=3)))
    rank = {core.BENIGN: 0, core.REVIEW: 1, core.MALICIOUS: 2}
    assert all(rank[b] >= rank[a] for a, b in zip(core.decide(L[:, :2]), core.decide(L)))


def test_the_choice_puts_false_alarms_before_detection():
    t = pd.DataFrame([{"net": n, "held_tool": "det", "method": m, "set": "recorded", "tool": "det", "cell": "recorded", "tunnels": 10, "malicious": h, "review": 0}
                      for n in "xy" for m, h in (("v3+v6", 1), (0, 3), (1, 6), (2, 9))])

    def frame(x):
        return pd.DataFrame([{"net": n, "held_tool": NONE, "method": m, "units": 10_000, "malicious": f} for n, fs in x.items() for m, f in zip(("v3+v6", 0, 1, 2), fs)])
    assert choose(frame({"x": (5, 5, 15, 16), "y": (0, 0, 0, 0)}), t)["config"] == 1  # 0.1 points are allowed, more are not
    assert choose(frame({"x": (95, 95, 100, 100), "y": (0, 0, 0, 0)}), t)["config"] == 0  # 1% is not under 1%
    c = choose(frame({"x": (0, 20, 30, 40), "y": (0, 0, 0, 0)}), t)
    assert c["config"] == 0 and not c["passed"]


def test_the_verdict_counts_malicious_only():
    from src.v10.summary import TARGETS, tools, verdict
    rows = [{"set": s, "tool": k, "cell": "c", "tunnels": 10, "malicious": 7, "review": 3, "net": "x", "held_tool": k, "method": m}
            for k in TARGETS for s in ("recorded", "slow tools", "tool bursts") for m in ("v3+v6", "v10")]
    n = pd.DataFrame([{"net": "x", "method": m, "fpr": 0.001, "mean: malicious": v} for m, v in (("v3+v6", 0.6), ("v10", 0.7))])
    v = verdict(n, tools(pd.DataFrame(rows)))
    assert v["detected"]["dns2tcp"] == 0.7 and not v["conditions"]["dns2tcp"] and v["conditions"]["mean_detection"] and not v["v10_succeeds"]


def test_v10_never_names_the_capture_or_an_address_and_has_new_seeds():
    for f in (ROOT / "src/v10").glob("*.py"):
        s = {n.value for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not any("own_capture" in x or x in ("queries.csv", "dst", "dst_ip", "ip_dst", "qtype") for x in s), f.name
    from src.data.build_v7_tables import REPLAY, SEEDS
    from src.v7 import bursts
    from src.v9 import tables as nine
    from src.v10 import tables
    old = {REPLAY["dev"], REPLAY["outer"], *SEEDS["dev"], *SEEDS["outer"], bursts.OWN_SEED, 61, 2041, 2042, nine.OUTER_REPLAY, *nine.OUTER_SEEDS}
    assert not old & {tables.OUTER_REPLAY, *tables.OUTER_SEEDS}


def test_only_features_that_passed_the_checks_are_used():
    import json
    from src.v10.checks import CHECKS, passed
    from src.v10.select import SELECTION
    if not (CHECKS.exists() and SELECTION.exists()):
        pytest.skip("not run yet")
    assert json.loads(SELECTION.read_text(encoding="utf-8"))["features"] == passed()


class Letters:
    """Stand-in for a v3 name model."""

    @staticmethod
    def score_names(subs, static=None):
        return np.array([len(s) >= 8 for s in subs], float)


class Mean:
    """Stand-in for the fitted layer."""

    @staticmethod
    def score(X):
        return X.mean(axis=1)


def test_the_final_detector_alerts_on_one_burst_and_not_on_ordinary_names(monkeypatch):
    from src.v6.core import RULES
    from src.v8 import final as v8_final
    from src.v10.final import FinalV10
    monkeypatch.setattr(v8_final, "run_v3", lambda ev, t0, models: (pd.DataFrame(columns=["host", "domain", "start", "votes"]), None))
    tunnel = pd.DataFrame({"ts": 30 * 3600 + 600 + np.arange(40) * 12.0, "src": "a", "name": [f"{random_name(30)}.t.com" for _ in range(40)]})
    plain = pd.DataFrame({"ts": 31 * 3600 + 600 + np.arange(9) * 12.0, "src": "a", "name": [f"{s}.p.com" for s in ("www", "a", "news", "login", "img.x", "cdn", "m", "developer", "shop.eu.x")]})
    ev = pd.concat([tunnel, plain, pd.DataFrame({"ts": np.arange(40) * 3600.0, "src": "a", "name": "www.example.net"})]).sort_values("ts", kind="stable").reset_index(drop=True)
    det = {"v3": [Letters()] * 5, "rule": RULES[0], "whitelist": frozenset()}
    ten = FinalV10({"model": Mean(), "alert": 0.7, "doubt": 0.6, "features": ["length_same", "alphabet", "encoded"], "names": 8})
    u, L, _, _ = ten.levels(ev, 0.0, det, baseline=np.arange(24))
    assert {u["name"][i]: x for i, x in enumerate(L[:, 2]) if x} == {"t.com": core.ALERT}


def test_own_scoring_waits_for_the_freeze_and_for_v9(monkeypatch, tmp_path):
    from src.v10 import own
    protocol = tmp_path / "p.md"
    protocol.write_text("## 6. Frozen files of v10\nNot frozen yet.\n", encoding="utf-8")
    monkeypatch.setattr(own, "PROTOCOL", protocol)
    with pytest.raises(SystemExit, match="not frozen"):
        own.main(False)
    monkeypatch.setattr(own, "frozen", lambda: {"src/v10/core.py": "x"})
    monkeypatch.setattr(own, "check_frozen", lambda ids: [])
    monkeypatch.setattr(own, "PATHS", {"v10": tmp_path / "a.csv"})
    monkeypatch.setattr(own.v7_own, "committed", lambda p: "v9" not in Path(p).name)
    with pytest.raises(SystemExit, match="v8 and v9 first"):
        own.main(False)
    (tmp_path / "a.csv").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit, match="already scored"):
        own.main(False)
