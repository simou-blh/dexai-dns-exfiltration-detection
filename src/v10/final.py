"""The final detector v10: configuration "final" of v10_selection.json on top of the frozen final v3 and v6.

The layer is fitted once on the four development networks and all tools. Model in data/processed/v10/final.joblib
(git-ignored); its limits and its scores of fixed inputs in results/tables/v10_final_reference.json, checked at every load.

Run once, after the selection is committed:  python -m src.v10.final
"""
import json

import joblib
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7.folds import NONE
from src.v8.final import KEYS, FinalV8
from src.v10 import core
from src.v10.select import SELECTION
from src.v10.tables import structure

METHODS = {"v3": (0,), "v6": (1,), "v3+v6": (0, 1), "structure layer": (2,), "v10": (0, 1, 2)}
REFERENCE = OUT_DIR / "v10_final_reference.json"


def path():
    return ROOT / load_config()["paths"]["processed_dir"] / "v10" / "final.joblib"


def reference(layer):
    X = np.random.default_rng(0).random((20, len(layer["features"])))
    return {"features": layer["features"], "names": layer["names"], "alert": repr(layer["alert"]), "doubt": repr(layer["doubt"]), "scores": [round(float(v), 9) for v in layer["model"].score(X)]}


def load():
    layer = joblib.load(path())
    if reference(layer) != json.loads(REFERENCE.read_text(encoding="utf-8")):
        raise SystemExit("the final layer of v10 does not match its reference; stop")
    return layer


def fit():
    from src.experiments.two_layer_outer import require_committed
    from src.v10.bench import Bench10
    require_committed(SELECTION)
    if REFERENCE.exists():
        raise SystemExit("the final layer is fitted once")
    s = json.loads(SELECTION.read_text(encoding="utf-8"))
    c, bench = core.CONFIGS[s["final"]["config"]], Bench10("dev", s["features"])
    a = ("", NONE, c["encoded"], c["model"], c["names"])
    parts = bench.limits(tuple(NETS), *a)
    layer = {"model": bench.model(tuple(NETS), *a), "alert": core.limit(parts, c["share"]), "doubt": core.limit(parts, core.REVIEW_SHARE),
             "features": bench.columns(c["encoded"]), "names": c["names"]}
    path().parent.mkdir(exist_ok=True)
    joblib.dump(layer, path())
    write_json(REFERENCE, reference(layer))


class FinalV10(FinalV8):
    """Units, v3 and v6 come from the code of v8, which is not changed; its burst column is replaced."""

    def __init__(self, layer=None):
        self.layer, self.windows = layer or load(), None
        self.config = {"cutoff": 0.5, "length": core.LENGTH, "new": False, "quantile": 1.0, "floor": np.inf}

    def counts(self, parts, det):
        self.windows = super().counts(parts, det)                # count: names with a v3 score of 0.5 or more
        return self.windows

    def levels(self, ev, t0, det, level=None, limit=None, baseline=None):
        u, L, level, limit = super().levels(ev, t0, det, level, limit, baseline)
        w, x = structure(ev["ts"] - t0, pd.factorize(ev["src"])[0], ev["name"])
        old = self.windows.reset_index(drop=True)
        if not np.array_equal(old["n_queries"].to_numpy(), w["n_queries"].to_numpy()):
            raise RuntimeError("windows do not match")
        old = old.loc[x.index]
        k = (old["n_unique"] >= self.layer["names"]).to_numpy()
        x = x.assign(log_new=core.log_new(old["n_new"]), encoded=(old["count"] / old["n_unique"]).to_numpy())[self.layer["features"]].to_numpy(float)
        at = pd.MultiIndex.from_frame(u[KEYS]).get_indexer(pd.MultiIndex.from_frame(old[KEYS]))
        best = core.unit_max(at[k], self.layer["model"].score(x[k]) if k.any() else np.zeros(0), len(u))
        L[:, 2] = np.where(u["name"].isin(det["whitelist"]), core.NO, core.levels(best, self.layer["alert"], self.layer["doubt"]))
        return u, L, level, limit

    @staticmethod
    def decide(L):
        return {m: core.decide(L[:, list(k)]) for m, k in METHODS.items()}


if __name__ == "__main__":
    from src.v10.final import fit                                # so that the stored model belongs to this module
    fit()
    print(REFERENCE.read_text(encoding="utf-8"))
