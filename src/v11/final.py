"""The final detector v11: v3 + v6 + the additive query-type layer (docs/blind_test_protocol_v11.md).

The layer is a positive-weight logistic regression on the five query-type shares (src/v11/core.py). It is
fitted on the TRAINING half only: the development records (data/processed/v7/records.parquet, where the
query type exists) and the ODD-numbered lab runs. A family of models is fitted leave-one-tool-out: the
"main" model on all training tools (for the benign and own-traffic scores), and one model per tool that
excludes that tool (for the held-out lab runs of blind test 1, so the layer never saw the tool it judges).

v3 and v6 inside v11 are the frozen final detectors (src.live.engine checks both against their references).
The model lives in data/processed/v11/final.joblib (git-ignored); its kept columns, the two additive limits
and its scores of a fixed probe are in results/tables/v11_final_reference.json, checked at every load.

Run once, after the lab run and before scoring:  python -I scripts/run_isolated.py src.v11.final
"""
import json

import joblib
import numpy as np
import pandas as pd

from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.pipeline import write_json
from src.v8 import core as v8core
from src.v8.final import FinalV8
from src.v10 import core as v10core
from src.v11 import core

METHODS = {"v3": (0,), "v6": (1,), "v3+v6": (0, 1), "qtype layer": (2,), "v11": (0, 1, 2)}
REFERENCE = OUT_DIR / "v11_final_reference.json"
# Fixed, in-distribution probe (share rows that sum to <= 1): benign-like all-zero, each pure type, and
# a few mixes. It spans the decision boundary so the reference catches a changed model, unlike a random matrix.
PROBE = np.array([
    [0, 0, 0, 0, 0], [1, 0, 0, 0, 0], [0, 1, 0, 0, 0], [0, 0, 1, 0, 0], [0, 0, 0, 1, 0], [0, 0, 0, 0, 1],
    [0.5, 0, 0, 0, 0], [0, 0, 0.5, 0, 0], [0, 0, 0, 0, 0.5], [0.3, 0, 0.3, 0, 0.4], [0.8, 0, 0.1, 0, 0.1],
    [0.2, 0.2, 0.2, 0.2, 0.2], [0.1, 0, 0, 0, 0], [0, 0, 0.1, 0, 0], [0.9, 0, 0, 0, 0.1],
], float)


def path():
    return ROOT / load_config()["paths"]["processed_dir"] / "v11" / "final.joblib"


def training():
    """(tunnel rows with their tool, benign rows per network) for the training half: dev records + odd lab runs."""
    rec = pd.read_parquet(ROOT / load_config()["paths"]["processed_dir"] / "v7" / "records.parquet")
    rec = rec[rec[core.SHARES].notna().all(axis=1)]
    dev_pos = rec[rec["tool"] != "benign"][[*core.SHARES, "tool"]].copy()
    dev_neg = {f"dev:{n}": g[core.SHARES].to_numpy(float) for n, g in rec[rec["tool"] == "benign"].groupby("net")}
    d, man = load_log(lab_dir() / "collector.csv"), load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"]
    pos = [dev_pos]
    for r in man.itertuples():
        if r.run % 2 == 0:                       # even runs are the held-out blind test; never trained on
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)]
        if len(ev) < core.MIN_Q:
            continue
        q = core.qshares(ev.rename(columns={"src_id": "src"}))
        if len(q):
            pos.append(q[[*core.SHARES]].assign(tool=r.tool))
    tunnels = pd.concat(pos, ignore_index=True)
    ben = d[d["role"] == "benign"]
    bq = core.qshares(ben.rename(columns={"src_id": "src"}))
    neg = {**dev_neg, "lab_benign": bq[core.SHARES].to_numpy(float)}
    return tunnels, neg


def _entry(model, alert, doubt):
    return {"cols": model.cols, "alert": round(alert, 9), "doubt": round(doubt, 9),
            "probe": [round(float(v), 9) for v in model.score(PROBE)]}


def fit():
    if REFERENCE.exists():
        raise SystemExit("v11 is fitted once; its reference already exists")
    tunnels, neg = training()
    tools = sorted(tunnels["tool"].unique())
    models, ref = {}, {}
    main = core.fit_layer(tunnels[core.SHARES].to_numpy(float), np.vstack(list(neg.values())), neg)
    models["main"], ref["main"] = {"model": main[0], "alert": main[1], "doubt": main[2]}, _entry(*main)
    for t in tools:
        keep = tunnels[tunnels["tool"] != t][core.SHARES].to_numpy(float)
        m = core.fit_layer(keep, np.vstack(list(neg.values())), neg)
        models[t], ref[t] = {"model": m[0], "alert": m[1], "doubt": m[2]}, _entry(*m)
    path().parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(models, path())
    write_json(REFERENCE, {"features": core.SHARES, "tools": tools, "models": ref})
    return models


def load():
    models = joblib.load(path())
    ref = {"features": core.SHARES, "tools": [t for t in models if t != "main"],
           "models": {k: _entry(v["model"], v["alert"], v["doubt"]) for k, v in models.items()}}
    if json.loads(json.dumps(ref)) != json.loads(REFERENCE.read_text(encoding="utf-8")):
        raise SystemExit("the final layer of v11 does not match its reference; stop")
    return models


class FinalV11:
    """Units, v3 and v6 from the code of v8 (unchanged); the burst column is replaced by the query-type layer."""

    def __init__(self, models=None):
        self.models = models or load()
        self.eng = FinalV8()

    def levels(self, ev, t0, det, which="main", level=None, limit=None, baseline=None):
        ev = ev.reset_index(drop=True)
        u, L8, level, limit = self.eng.levels(ev, t0, det, level, limit, baseline)
        m = self.models[which]
        q = core.qshares(ev)                                     # same src factorisation and t0 as the units
        best = np.full(len(u), -np.inf)
        if len(q):
            at = pd.MultiIndex.from_frame(u[["src", "name", "hour"]]).get_indexer(
                pd.MultiIndex.from_frame(q.rename(columns={"dom": "name"})[["src", "name", "hour"]]))
            s = m["model"].score(q[core.SHARES].to_numpy(float))
            k = at >= 0
            best = v8core.unit_max(at[k], s[k], len(u))
        qlevel = np.where(u["name"].isin(det["whitelist"]), v8core.NO, v10core.levels(best, m["alert"], m["doubt"]))
        return u, np.column_stack([L8[:, 0], L8[:, 1], qlevel]), level, limit

    @staticmethod
    def decide(L):
        return {m: v8core.decide(L[:, list(k)]) for m, k in METHODS.items()}


if __name__ == "__main__":
    from src.v11.final import fit                                # so the stored model belongs to this module
    fit()
    print(REFERENCE.read_text(encoding="utf-8"))
