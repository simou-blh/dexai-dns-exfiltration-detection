"""The dashboard's v14 verdict (dashboard/verdict.py) must feed the FROZEN v14 exactly as the
committed offline scorer does (src/experiments/score_v14_lab.py, _score_stream), so that a live
decision and an offline decision on the same input are identical. These tests use a FakeV14 that
records how it was called -- they check the wrapper's contract without loading the heavy models.
A real end-to-end identity check against the actual FinalV14 is run separately (see the commit note)."""
import numpy as np
import pandas as pd

from dashboard import names, verdict
from src.v5.core import baseline_hours
from src.v8 import core as v8core
from src.v4.longwin import HOUR


class FakeV14:
    """Stands in for FinalV14. Records the arguments of levels() and returns a chosen L."""

    def __init__(self, L):
        self.L = np.asarray(L)
        self.calls = []

    def levels(self, ev, t0, det, which="main", baseline=None):
        self.calls.append({"ev": ev.copy(), "t0": t0, "which": which, "baseline": baseline})
        # one unit per (src, name, hour), in first-appearance order, matching len(self.L)
        hour = ((ev["ts"].to_numpy(float) - t0) // HOUR).astype(int)
        u = (ev.assign(hour=hour)[["src", "name", "hour"]].drop_duplicates().reset_index(drop=True))
        assert len(u) == len(self.L), f"test set up wrong: {len(u)} units vs {len(self.L)} L rows"
        return u, self.L, None, None


def _events(qtype=True):
    """Two sources, two hours, four distinct (src,name,hour) units."""
    rows = []
    for h in (0, 1):
        for i in range(6):
            rows.append((h * HOUR + i, "10.0.0.5", "aaa.example.com"))
            rows.append((h * HOUR + 100 + i, "10.0.0.9", "bbb.test"))
    ev = pd.DataFrame(rows, columns=["ts", "src", "name"]).astype({"ts": float})
    if qtype:
        ev["qtype"] = "TXT"
    return ev


def test_feeds_v14_like_the_offline_path():
    ev = _events(qtype=True).sample(frac=1, random_state=0).reset_index(drop=True)  # shuffle: wrapper must sort
    L = np.array([[v8core.ALERT, v8core.NO, v8core.NO], [v8core.NO, v8core.NO, v8core.NO],
                  [v8core.NO, v8core.WEAK, v8core.NO], [v8core.NO, v8core.NO, v8core.ALERT]])
    fake = FakeV14(L)
    out, info = verdict.score(ev, det={}, fv14=fake)
    call = fake.calls[0]
    fed = call["ev"]
    # src factorised to contiguous ids in first-appearance order
    assert set(np.unique(fed["src"])) == {0, 1}
    assert list(fed["src"].to_numpy()[:1]) == [0]
    # ts-sorted and t0 = min ts
    assert fed["ts"].is_monotonic_increasing
    assert call["t0"] == float(ev["ts"].min())
    # which = general model, baseline = the offline rule
    assert call["which"] == "main"
    expected_base = baseline_hours(np.unique(((fed["ts"].to_numpy() - call["t0"]) // HOUR).astype(int)))
    assert np.array_equal(call["baseline"], expected_base)
    # decision = frozen decide over all three columns
    assert np.array_equal(out["decision"].to_numpy(), v8core.decide(L[:, [0, 1, 2]]))
    assert info["qtype_active"] and info["MALICIOUS"] == 2 and info["REVIEW"] == 1
    assert info["fired"][names.RAPIDE] and info["fired"][names.DEGUISEMENT] and not info["fired"][names.PATIENT]


def test_qtype_absent_forces_deguisement_off():
    ev = _events(qtype=False)                       # no qtype column: the live feed
    L = np.array([[v8core.NO, v8core.NO, v8core.ALERT], [v8core.NO, v8core.NO, v8core.NO],
                  [v8core.ALERT, v8core.NO, v8core.NO], [v8core.NO, v8core.WEAK, v8core.NO]])
    fake = FakeV14(L)
    out, info = verdict.score(ev, det={}, fv14=fake)
    assert not info["qtype_active"]
    # a placeholder qtype is supplied so qshares can run
    assert "qtype" in fake.calls[0]["ev"].columns
    # the Déguisement column is forced to NO: unit 0 (ALERT only via qtype) must not be MALICIOUS
    forced = L.copy()
    forced[:, verdict.COLS[names.DEGUISEMENT]] = v8core.NO
    assert np.array_equal(out["decision"].to_numpy(), v8core.decide(forced[:, [0, 1, 2]]))
    assert out["decision"].to_numpy()[0] == v8core.BENIGN
    assert (out[names.DEGUISEMENT] == "—").all()
    assert not info["fired"][names.DEGUISEMENT]


def test_has_qtype_and_state():
    assert verdict.has_qtype(_events(qtype=True))
    assert not verdict.has_qtype(_events(qtype=False))
    assert not verdict.has_qtype(_events(qtype=False).assign(qtype=""))   # present but all empty
    assert verdict.state({"MALICIOUS": 1, "units": 3}) == "ATTACK"
    assert verdict.state({"REVIEW": 2, "units": 3}) == "REVIEW"
    assert verdict.state({"units": 3}) == "SAFE"
    assert verdict.state({"units": 0}) == "NONE"
