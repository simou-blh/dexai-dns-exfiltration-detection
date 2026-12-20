"""The final detector v7: configuration "final" of v7_selection.json, limits and whitelist from the four development networks.

v3 and v6 inside it are the frozen final detectors (src.live.engine checks both against their references). v7 did not beat them and is not used; it is kept for one blind score.
Running this module writes results/tables/v7_final_reference.json, which the blind test must reproduce
exactly:  python -m src.v7.final
"""
import json

import numpy as np
import pandas as pd

from src.data.build_v6_tables import benign_units
from src.data.build_v7_tables import tables
from src.data.inspect_quality import OUT_DIR
from src.live.engine import run_v3
from src.tunnel.pipeline import write_json
from src.v6.core import limits
from src.v6.select import NETS
from src.v7 import core
from src.v7.bench import Bench
from src.v7.folds import NONE
from src.v7.select import SELECTION

REFERENCE = OUT_DIR / "v7_final_reference.json"
METHODS = {"v3": ((0,), "any"), "v6": ((1,), "any"), "v3+v6": ((0, 1), "any"), "burst layer": ((2,), "any"), "v7": ((0, 1, 2), None)}


class FinalV7:
    def __init__(self):
        self.config = core.CONFIGS[json.loads(SELECTION.read_text(encoding="utf-8"))["final"]["config"]]
        self.model, self.p = Bench("dev").limits(self.config["score"], NETS, NONE)
        counts = np.arange(100_000)
        need = {a: counts[self.p(np.log1p(counts)) <= a] for a in (self.config["alpha"], core.REVIEW_ALPHA)} if self.model is None else {}
        first = {f"new_names_in_5_min_for_{a:.1%}": int(x[0]) if len(x) else "never" for a, x in need.items()}
        self.reference = {"config": core.label(self.config), **first, "units": {n: len(v) for n, v in self.p.parts.items()},
                          "score_sum": {n: round(float(v[np.isfinite(v)].sum()), 6) for n, v in self.p.parts.items()},
                          "model": None if self.model is None else [round(float(x), 9) for x in (*self.model[-1].coef_[0], *self.model[-1].intercept_)]}

    def check(self):
        if json.loads(json.dumps(self.reference)) != json.loads(REFERENCE.read_text(encoding="utf-8")):
            raise SystemExit("the final detector v7 is not reproduced; stop")

    def levels(self, ev, t0, det, level=None, limit=None, baseline=None):
        """Units of events (ts, src, name) with the level of each layer and whether it could look.

        level, limit: local levels of v6 and of the burst layer; made from the hours `baseline` when not given."""
        ev = ev.assign(src=pd.factorize(ev["src"])[0])
        u, _ = benign_units(ev, t0)
        keys = ["src", "name", "hour"]
        parts = tables(ev["ts"] - t0, ev["src"], ev["name"])
        three = run_v3(ev, t0, det["v3"])[0]
        three = three.assign(src=three["host"], name=three["domain"], hour=np.floor(three["start"].astype(float) + 1e-9).astype(int))
        extra = three[keys].drop_duplicates().merge(u[keys], how="left", indicator=True)
        u = pd.concat([u, extra.loc[extra["_merge"] == "left_only", keys]], ignore_index=True).astype({"src": int, "hour": int})
        u[core.v6.STATS] = u[core.v6.STATS].fillna(0.0)
        at = pd.MultiIndex.from_frame(u[keys])
        votes = core.unit_max(at.get_indexer(pd.MultiIndex.from_frame(three[keys])), three["votes"].to_numpy(float), len(u))
        w = parts["windows"]
        w = w[w["length"] == core.LENGTH].merge(parts["rhythm"][[*keys, "gap_sd_6h"]], on=keys, how="left", validate="m:1")
        m = core.unit_max(at.get_indexer(pd.MultiIndex.from_frame(w[keys])), core.score(core.burst_features(w), self.model), len(u))
        if level is None:
            first = u["hour"].isin(baseline).to_numpy()
            level = limits(u[first & ~u["n_24"].isna().to_numpy()])
            limit = float(np.quantile(np.where(np.isneginf(m[first]), -1e9, m[first]), core.LOCAL_QUANTILE, method="higher")) if self.config["local"] else -np.inf
        six = core.v6_levels(u, u.groupby(["src", "name"]).ngroup().to_numpy(), level, det["rule"], det["whitelist"])
        white = u["name"].isin(det["whitelist"]).to_numpy()
        burst = np.where((m > limit) & ~white, core.levels(self.p(m), self.config["alpha"]), core.NO)
        L = np.column_stack([core.v3_levels(votes), six[0], burst])
        return u, L, np.column_stack([np.isfinite(votes), six[1], np.isfinite(m)]), level, limit

    def decide(self, L, seen):
        """Method -> decision of every unit."""
        return {m: core.combine(L[:, list(k)], seen[:, list(k)], how or self.config["combine"]) for m, (k, how) in METHODS.items()}


if __name__ == "__main__":
    write_json(REFERENCE, FinalV7().reference)
    print(REFERENCE.read_text(encoding="utf-8"))
