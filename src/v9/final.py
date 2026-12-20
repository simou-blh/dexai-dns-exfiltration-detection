"""The final detector v9: configuration "final" of v9_selection.json on top of the frozen final v3 and v6.

Nothing is fitted: windows, name scores and units come from the code of v8, which is not changed.
"""
import json

import numpy as np
import pandas as pd

from src.v8.final import KEYS, FinalV8
from src.v9 import core
from src.v9.select import SELECTION

METHODS = {"v3": (0,), "v6": (1,), "v3+v6": (0, 1), "burst layer": (2,), "v9": (0, 1, 2)}


class FinalV9(FinalV8):
    def __init__(self, config=None):
        self.rule = config or core.CONFIGS[json.loads(SELECTION.read_text(encoding="utf-8"))["final"]["config"]]
        self.config = {**{k: self.rule[k] for k in ("cutoff", "length", "new", "floor")}, "quantile": core.OWN}
        self.windows = None

    def counts(self, parts, det):
        self.windows = super().counts(parts, det)                # kept: v8 only needs the highest window of a unit, v9 all of them
        return self.windows

    def levels(self, ev, t0, det, level=None, limit=None, baseline=None):
        """As in v8, with the level of the burst layer of v9 in the third column."""
        u, L, level, limit = super().levels(ev, t0, det, level, limit, baseline)
        if not self.rule["own"]:
            own = np.full(len(u), -1.0)
        elif isinstance(limit, pd.Series):
            own = u["src"].map(limit).fillna(-1).to_numpy(float)
        else:
            own = np.full(len(u), float(limit))
        w = self.windows
        unit = pd.MultiIndex.from_frame(u[KEYS]).get_indexer(pd.MultiIndex.from_frame(w[KEYS]))
        group, window = u.groupby(["src", "name"]).ngroup().to_numpy()[unit], np.rint(w["start"].to_numpy(float) * 3600 / self.rule["length"]).astype(np.int64)
        o = np.lexsort((window, group))
        hit = core.is_burst(w["count"].to_numpy(float), own[unit], self.rule["floor"])
        n = core.unit_bursts(unit[o], group[o], window[o], hit[o], len(u))
        L[:, 2] = np.where(u["name"].isin(det["whitelist"]), core.NO, core.levels(n))
        return u, L, level, limit

    @staticmethod
    def decide(L):
        return {m: core.decide(L[:, list(k)]) for m, k in METHODS.items()}
