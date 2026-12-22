"""The final detector v14: frozen v13 with exactly ONE change -- the condition under which the
query-type layer may raise REVIEW (WEAK). v3, v6, the raw-name scope filter, the v6 plain uniqueness
floor, the query-type model weights and the query-type MALICIOUS threshold (alert) are byte-for-byte v13.

v14's MALICIOUS decision is therefore identical to v13 on every unit; only some units v13 calls REVIEW
can become BENIGN. Pre-registered in docs/v14_dev_pass_conditions.md.

RULE is the single frozen choice (set by the dev-pass selection, docs/v14_dev_pass_conditions.md):
  "a" higher REVIEW threshold doubt' = midpoint(doubt, alert)
  "b" REVIEW window needs non-plain count >= 2*c_min
  "c" REVIEW needs >= 2 windows at the doubt score (within-unit persistence)
"""
import numpy as np
import pandas as pd

from src.v8 import core as v8core
from src.v10 import core as v10core
from src.v11 import core as v11core
from src.v13 import core
from src.v13.final import FinalV13

RULE = "c"                      # frozen choice; see docs/v14_dev_pass_conditions.md selection
PERSIST = 2                     # rule c: minimum windows at doubt
COUNT_MULT = 2                  # rule b: REVIEW non-plain count >= COUNT_MULT * c_min


class FinalV14:
    def __init__(self, rule=RULE, models=None):
        self.rule = rule
        self.v13 = FinalV13(models=models)
        self.models = self.v13.models
        self.floor = self.v13.floor

    def _qtype_column(self, ev, u, det, which):
        """Recompute ONLY the query-type level column under the v14 REVIEW rule (pre-scope)."""
        m = self.models[which]
        alert, doubt, s_min, c_min = m["alert"], m["doubt"], m["s_min"], m["c_min"]
        t0q = float(ev["ts"].min())
        q = v11core.qshares(ev)
        n = len(u)
        qlevel = np.full(n, v8core.NO)
        if len(q):
            npw = core.nonplain_per_window(ev, t0q)
            qj = q.merge(npw[["src", "dom", "w10", "nonplain_share", "nonplain_count"]],
                         on=["src", "dom", "w10"], how="left").fillna({"nonplain_share": 0.0, "nonplain_count": 0.0})
            raw = m["model"].score(qj[v11core.SHARES].to_numpy(float))
            np_share = qj["nonplain_share"].to_numpy()
            np_count = qj["nonplain_count"].to_numpy()
            below = (np_share < s_min) | (np_count < c_min)       # the frozen ALERT gate
            s = np.where(below, -np.inf, raw)
            at = pd.MultiIndex.from_frame(u[["src", "name", "hour"]]).get_indexer(
                pd.MultiIndex.from_frame(qj.rename(columns={"dom": "name"})[["src", "name", "hour"]]))
            k = at >= 0
            atk, sk = at[k], s[k]
            best = v8core.unit_max(atk, sk, n)                    # ALERT path: identical to v13
            alert_hit = best >= alert
            if self.rule == "a":
                doubt_a = (doubt + alert) / 2.0
                rev_hit = (best >= doubt_a) & ~alert_hit
            elif self.rule == "b":
                s_rev = np.where(below | (np_count < COUNT_MULT * c_min), -np.inf, raw)
                best_rev = v8core.unit_max(at[k], s_rev[k], n)
                rev_hit = (best_rev >= doubt) & ~alert_hit
            elif self.rule == "c":
                ndoubt = np.zeros(n)
                np.add.at(ndoubt, atk, (sk >= doubt).astype(float))
                rev_hit = (ndoubt >= PERSIST) & ~alert_hit
            else:
                raise ValueError(f"unknown v14 rule {self.rule!r}")
            qlevel = np.where(alert_hit, v8core.ALERT, np.where(rev_hit, v8core.WEAK, v8core.NO))
        qlevel = np.where(u["name"].isin(det["whitelist"]), v8core.NO, qlevel)
        return qlevel

    def levels(self, ev, t0, det, which="main", baseline=None):
        ev = ev.reset_index(drop=True)
        u, L13, level, limit = self.v13.levels(ev, t0, det, which=which, baseline=baseline)
        qlevel = self._qtype_column(ev, u, det, which)
        # apply the SAME scope filter v13 applies to the qtype column
        t0q = float(ev["ts"].min())
        sc = core.unit_scope(ev, t0q)
        insc = u[["src", "name", "hour"]].merge(sc, on=["src", "name", "hour"], how="left")["in_scope"].fillna(True).to_numpy().astype(bool)
        qlevel = np.where(insc, qlevel, v8core.NO)
        return u, np.column_stack([L13[:, 0], L13[:, 1], qlevel]), level, limit

    @staticmethod
    def decide(L):
        from src.v13.final import METHODS
        return {mth: v8core.decide(L[:, list(k)]) for mth, k in METHODS.items()}
