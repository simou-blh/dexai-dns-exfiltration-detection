"""Detector v8: encoded names, limits per source, additive decision, selection (docs/v8_plan.md). SYNTHETIC data only."""
import ast
from itertools import product
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.v7.folds import NONE
from src.v8 import core
from src.v8.select import choose

ROOT = Path(__file__).resolve().parents[1]
L3 = (core.NO, core.WEAK, core.ALERT)


def test_the_burst_layer_never_lowers_v3_or_v6():
    rank = {core.BENIGN: 0, core.REVIEW: 1, core.MALICIOUS: 2}
    x = np.array(list(product(L3, L3, L3)))
    old, new = core.decide(x[:, 0], x[:, 1]), core.decide(x[:, 0], x[:, 1], x[:, 2])
    assert all(rank[b] >= rank[a] for a, b in zip(old, new))
    assert (new[old == core.MALICIOUS] == core.MALICIOUS).all()
    assert (old == new)[x[:, 2] == core.NO].all() and (new[x[:, 2] == core.ALERT] == core.MALICIOUS).all()


def test_every_source_has_its_own_limit_and_the_floor_is_global():
    src, base = np.array([1, 1, 1, 2, 2, 3]), np.array([1, 1, 0, 1, 0, 0], bool)
    best = np.array([5.0, 30, 40, 2, 40, 40])
    lim = core.source_limits(src, base, best, 1.0)
    assert lim.to_dict() == {1: 30.0, 2: 2.0}                    # the scored 40 is not used, source 3 has no baseline
    own = pd.Series(src).map(lim).fillna(-1).to_numpy()
    assert core.levels(best, own, 12).tolist() == [core.NO, core.WEAK, core.ALERT, core.NO, core.ALERT, core.ALERT]
    assert core.levels([3.0], [-1], 12).tolist() == [core.NO]    # over the own limit but under the floor


def test_only_encoded_names_count():
    assert core.count([10, 3], [4, 9], False).tolist() == [10, 3] and core.count([10, 3], [4, 9], True).tolist() == [4, 3]
    assert core.unit_count(np.array([0, 0]), np.array([2.0, 7.0]), 2).tolist() == [7.0, 0.0]
    assert len(core.CONFIGS) == 192 and len({core.label(c) for c in core.CONFIGS}) == 192


def test_choice_limits_the_added_false_alarms_and_ignores_the_held_out_tool():
    b = pd.DataFrame([{"net": "x", "held_tool": NONE, "method": m, "units": 1000, "malicious": f} for m, f in (("v3+v6", 30), (0, 31), (1, 31), (2, 32))])
    t = pd.DataFrame([{"net": "x", "held_tool": k, "method": m, "set": "recorded", "tool": k, "cell": "recorded", "tunnels": 10, "malicious": a, "review": 0}
                      for m, k, a in (("v3+v6", "iodine", 0), ("v3+v6", "det", 0), (0, "iodine", 10), (0, "det", 0), (1, "iodine", 0), (1, "det", 9),
                                      (2, "iodine", 10), (2, "det", 10))])
    assert choose(b, t)["config"] == 0 and choose(b, t, "iodine")["config"] == 1 and choose(b, t)["passed"]
    assert not choose(b[b["method"] != 0][lambda x: x["method"] != 1], t)["passed"]


def test_v8_code_never_names_the_capture_or_an_address():
    for f in (ROOT / "src/v8").glob("*.py"):
        s = {n.value for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not any("own_capture" in x or x in ("queries.csv", "dst", "dst_ip", "ip_dst") for x in s), f.name


def test_seeds_of_the_outer_tunnels_are_new():
    from src.data.build_v7_tables import REPLAY, SEEDS
    from src.v7 import bursts
    from src.v8 import encoded
    old = {v for k, v in REPLAY.items() if k != encoded.OUTER} | {s for k, v in SEEDS.items() if k != encoded.OUTER for s in v} | {bursts.OWN_SEED}
    assert not old & {encoded.OUTER_REPLAY, *encoded.OUTER_SEEDS}


def test_selection_uses_only_variants_that_passed_the_checks():
    import json
    from src.v8.checks import CHECKS, passed
    from src.v8.select import SELECTION
    if not (CHECKS.exists() and SELECTION.exists()):
        pytest.skip("not run yet")
    good, ok = passed()
    s = json.loads(SELECTION.read_text(encoding="utf-8"))
    used = [s["final"]["config"], *(c["config"] for o in s["outer"].values() for c in o.values())]
    assert s["checks_passed"] == ok and all(core.variant(core.CONFIGS[i]) in good for i in used)


class Letters:
    """Stand-in for a v3 name model: names with many digits look encoded."""

    @staticmethod
    def score_names(subs, static=None):
        return np.array([sum(c.isdigit() for c in s) >= 8 for s in subs], float)


def test_a_burst_of_encoded_names_is_found_and_one_of_words_is_not(monkeypatch):
    from src.v8 import final
    none = pd.DataFrame(columns=["host", "domain", "start", "votes"])
    monkeypatch.setattr(final, "run_v3", lambda ev, t0, models: (none, None))
    rng, t = np.random.default_rng(0), np.arange(40) * 12.0 + 30 * 3600
    encoded = [f"{rng.integers(10**11, 10**12)}.enc.example.com" for _ in t]
    ev = pd.concat([pd.DataFrame({"ts": t, "src": 0, "name": encoded}), pd.DataFrame({"ts": t, "src": 0, "name": [f"w{chr(97 + i % 26)}{i}.example.org" for i in range(40)]}),
                    pd.DataFrame({"ts": np.arange(30) * 3600.0, "src": 0, "name": "www.example.net"})], ignore_index=True).sort_values("ts", kind="stable").reset_index(drop=True)
    from src.v6.core import RULES
    det = {"v3": [Letters()] * 5, "rule": next(iter(RULES.values())) if isinstance(RULES, dict) else RULES[0], "whitelist": frozenset()}
    f = object.__new__(final.FinalV8)
    f.config = {"cutoff": 0.9, "length": 600, "new": True, "quantile": 1.0, "floor": 12}
    u, L, _, limit = f.levels(ev, 0.0, det, baseline=np.arange(24))
    hit = set(u.loc[L[:, 2] == core.ALERT, "name"])
    assert hit == {"example.com"} and (f.decide(L)["v8"][L[:, 2] == core.ALERT] == core.MALICIOUS).all()
    _, L, _, _ = f.levels(ev, 0.0, {**det, "whitelist": frozenset({"example.com"})}, baseline=np.arange(24))
    assert not (L[:, 2] == core.ALERT).any()


def test_own_scoring_waits_for_the_freeze_and_for_v7(monkeypatch, tmp_path):
    from src.v8 import own
    protocol = tmp_path / "p.md"
    protocol.write_text("## 6. Frozen files of v8\nNot frozen yet.\n", encoding="utf-8")
    monkeypatch.setattr(own, "PROTOCOL", protocol)
    with pytest.raises(SystemExit, match="not frozen"):
        own.main(False)
    monkeypatch.setattr(own, "frozen", lambda: {"src/v8/core.py": "x"})
    monkeypatch.setattr(own, "check_frozen", lambda ids: [])
    monkeypatch.setattr(own, "PATHS", {"v8": tmp_path / "a.csv"})
    monkeypatch.setattr(own.v7_own, "committed", lambda p: "v7" not in Path(p).name)
    with pytest.raises(SystemExit, match="then v7 first"):
        own.main(False)
    (tmp_path / "a.csv").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit, match="already scored"):
        own.main(False)
