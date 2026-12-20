"""The final detector v8: configuration "final" of v8_selection.json on top of the frozen final v3 and v6.

It has nothing fitted of its own: name scores, whitelist and rules come from the frozen detectors
(src.live.engine checks both against their references), the limit of a source from its own baseline.
"""
import json

import numpy as np
import pandas as pd

from src.data.build_v6_tables import benign_units
from src.data.build_v7_tables import tables
from src.live.engine import run_v3
from src.tunnel import layers as la
from src.v6.core import STATS, limits
from src.v8 import core
from src.v8.select import SELECTION

METHODS = {"v3": (0,), "v6": (1,), "v3+v6": (0, 1), "burst layer": (2,), "v8": (0, 1, 2)}
KEYS = ["src", "name", "hour"]


class FinalV8:
    def __init__(self):
        self.config = core.CONFIGS[json.loads(SELECTION.read_text(encoding="utf-8"))["final"]["config"]]

    def counts(self, parts, det):
        """Windows of the chosen length with the count of encoded names."""
        w, p, subs = parts["windows"], parts["pairs"], parts["names"]["sub"].tolist()
        if not subs:
            return w.assign(count=0.0)
        static = la.static_features(subs)
        s = np.mean([m.score_names(subs, static) for m in det["v3"]], axis=0)
        n = np.bincount(p["window"], weights=p["n_names"] * (s[p["sub"]] >= self.config["cutoff"]), minlength=len(w))
        k = (w["length"] == self.config["length"]).to_numpy()
        return w[k].assign(count=core.count(n[k], w.loc[k, "n_new"], self.config["new"]))

    def levels(self, ev, t0, det, level=None, limit=None, baseline=None):
        """Units of events (ts, src, name) with the level of v3, v6 and the burst layer.

        level, limit: limits of v6 and one limit of the burst layer for every source; made from the hours
        `baseline` when not given, the second one then for each source apart. Returns them too."""
        ev = ev.assign(src=pd.factorize(ev["src"])[0])
        u, _ = benign_units(ev, t0)
        three = run_v3(ev, t0, det["v3"])[0]
        three = three.assign(src=three["host"], name=three["domain"], hour=np.floor(three["start"].astype(float) + 1e-9).astype(int))
        w = self.counts(tables(ev["ts"] - t0, ev["src"], ev["name"]), det)
        extra = three[KEYS].drop_duplicates().merge(u[KEYS], how="left", indicator=True)
        u = pd.concat([u, extra.loc[extra["_merge"] == "left_only", KEYS]], ignore_index=True).astype({"src": int, "hour": int})
        u[STATS] = u[STATS].fillna(0.0)
        at = pd.MultiIndex.from_frame(u[KEYS])
        votes = core.unit_max(at.get_indexer(pd.MultiIndex.from_frame(three[KEYS])), three["votes"].to_numpy(float), len(u))
        where = at.get_indexer(pd.MultiIndex.from_frame(w[KEYS]))
        if (where < 0).any():
            raise RuntimeError("a window has no unit")
        best = core.unit_count(where, w["count"].to_numpy(float), len(u))
        if level is None:
            first = u["hour"].isin(baseline).to_numpy()
            level = limits(u[first & ~u["n_24"].isna().to_numpy()])
            limit = core.source_limits(u["src"], first, best, self.config["quantile"])
        own = u["src"].map(limit).fillna(-1).to_numpy(float) if isinstance(limit, pd.Series) else np.full(len(u), float(limit))
        six = core.v6_levels(u, u.groupby(["src", "name"]).ngroup().to_numpy(), level, det["rule"], det["whitelist"])[0]
        burst = np.where(u["name"].isin(det["whitelist"]), core.NO, core.levels(best, own, self.config["floor"]))
        return u, np.column_stack([core.v3_levels(votes), six, burst]), level, limit

    @staticmethod
    def decide(L):
        """Method -> decision of every unit."""
        return {m: core.decide(L[:, list(k)]) for m, k in METHODS.items()}
