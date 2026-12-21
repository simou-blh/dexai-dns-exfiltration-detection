"""The final detector v12: frozen v3 + v6 + v11 files unchanged, wrapped with the three additions of
docs/v12_dev_pass_conditions.md (scope filter; v6 within-window uniqueness gate that downgrades MALICIOUS to
REVIEW; a retrained query-type layer with a minimum non-plain share AND absolute count floor). No allowlists.

The query-type model reuses v11's feature pipeline (src.v11.core.qshares / SHARES) and is refit on the same
training half (dev records + odd lab runs), leave-one-tool-out like v11, with the floor recalibrated on benign.
v3 and v6 are the frozen final detectors from src.live.engine. The models live in data/processed/v12/final.joblib
(git-ignored); their columns, limits, floors, the uniqueness floor and a fixed probe are in
results/tables/v12_final_reference.json and checked at every load.

    python -I scripts/run_isolated.py src.v12.final
"""
import json

import joblib
import numpy as np
import pandas as pd

from src.data.build_dev_names import dev_dir
from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.pipeline import write_json
from src.v4.longwin import HOUR
from src.v8 import core as v8core
from src.v8.final import FinalV8
from src.v10 import core as v10core
from src.v11 import core as v11core
from src.v11.final import PROBE
from src.v12 import core

METHODS = {"v3": (0,), "v6": (1,), "v3+v6": (0, 1), "qtype layer": (2,), "v12": (0, 1, 2)}
REFERENCE = OUT_DIR / "v12_final_reference.json"


def path():
    return ROOT / load_config()["paths"]["processed_dir"] / "v12" / "final.joblib"


def _lab_rows(ev):
    """Share rows + non-plain (share, count) for a lab event slice (columns ts, src, name, qtype)."""
    t0 = float(ev["ts"].min())
    q = v11core.qshares(ev)
    npw = core.nonplain_per_window(ev, t0)
    return q.merge(npw[["src", "dom", "w10", "nonplain_share", "nonplain_count"]], on=["src", "dom", "w10"], how="left")


def training():
    """Tunnel rows (shares + tool + non-plain) and benign rows per network, training half: dev records + odd lab runs."""
    rec = pd.read_parquet(ROOT / load_config()["paths"]["processed_dir"] / "v7" / "records.parquet")
    rec = rec[rec[v11core.SHARES].notna().all(axis=1)].copy()
    rec["nonplain_share"] = rec["share_other"]                       # records: share_other already = all non-plain
    rec["nonplain_count"] = (rec["nonplain_share"] * rec["queries"]).round()
    keep = [*v11core.SHARES, "nonplain_share", "nonplain_count"]
    pos = [rec[rec["tool"] != "benign"][[*keep, "tool"]].copy()]
    neg = {f"dev:{n}": g[keep].copy() for n, g in rec[rec["tool"] == "benign"].groupby("net")}
    d, man = load_log(lab_dir() / "collector.csv"), load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"].rename(columns={"src_id": "src"})
    for r in man.itertuples():
        if r.run % 2 == 0:                                           # even runs are held out (blind test 1)
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)]
        if len(ev) < core.MIN_Q:
            continue
        q = _lab_rows(ev)
        if len(q):
            pos.append(q[keep].assign(tool=r.tool))
    tunnels = pd.concat(pos, ignore_index=True)
    ben = d[d["role"] == "benign"].rename(columns={"src_id": "src"})
    neg["lab_benign"] = _lab_rows(ben)[keep]
    return tunnels, neg


def tunnel_uniqueness():
    """Within-unit uniqueness of every training tunnel (lab odd runs + extracted dev tunnels), for the v6 floor."""
    vals, sources = [], []
    d, man = load_log(lab_dir() / "collector.csv"), load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"].rename(columns={"src_id": "src"})
    for r in man.itertuples():
        if r.run % 2 == 0:
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)]
        if len(ev) >= core.MIN_Q:
            u = core.unit_uniqueness(ev, float(ev["ts"].min()))
            vals.append(u["uniqueness"].to_numpy())
            sources.append(f"lab:{r.tool}")
    missing = []
    for net in ("Tu", "GraphTunnel", "Korving", "UFU"):
        p = dev_dir() / f"{net}.parquet"
        if not p.exists():
            missing.append(net)
            continue
        ev = pd.read_parquet(p)
        ev = ev[ev["tool"] != "benign"]
        if len(ev) >= core.MIN_Q:
            u = core.unit_uniqueness(ev, float(ev["ts"].min()))
            vals.append(u["uniqueness"].to_numpy())
            sources.append(f"dev:{net}")
    allv = np.concatenate(vals) if vals else np.array([1.0])
    return allv, sources, missing


def _entry(model, alert, doubt, s_min, c_min):
    return {"cols": model.cols, "alert": round(alert, 9), "doubt": round(doubt, 9),
            "s_min": round(s_min, 9), "c_min": round(c_min, 6),
            "probe": [round(float(v), 9) for v in model.score(PROBE)]}


def _fit_one(tunnels, neg, mask):
    pos_sh = tunnels.loc[mask, v11core.SHARES].to_numpy(float)
    pos_np = tunnels.loc[mask, ["nonplain_share", "nonplain_count"]].to_numpy(float)
    parts = {n: g[v11core.SHARES].to_numpy(float) for n, g in neg.items() if len(g)}
    neg_all = np.vstack(list(parts.values()))
    neg_np = np.vstack([g[["nonplain_share", "nonplain_count"]].to_numpy(float) for g in neg.values() if len(g)])
    return core.fit_layer(pos_sh, neg_all, parts, pos_np, neg_np)


def uniq_floor(allv):
    """Largest round value (0.05 grid) strictly below every training tunnel's within-unit uniqueness."""
    m = float(np.min(allv))
    f = np.floor((m - 1e-9) / 0.05) * 0.05
    return round(max(f, 0.0), 2)


def fit():
    if REFERENCE.exists():
        raise SystemExit("v12 is fitted once; its reference already exists")
    tunnels, neg = training()
    tools = sorted(tunnels["tool"].unique())
    allv, uniq_sources, missing = tunnel_uniqueness()
    floor = uniq_floor(allv)
    models, ref = {}, {}
    main = _fit_one(tunnels, neg, np.ones(len(tunnels), bool))
    models["main"] = {"model": main[0], "alert": main[1], "doubt": main[2], "s_min": main[3], "c_min": main[4]}
    ref["main"] = _entry(*main)
    for t in tools:
        m = _fit_one(tunnels, neg, (tunnels["tool"] != t).to_numpy())
        models[t] = {"model": m[0], "alert": m[1], "doubt": m[2], "s_min": m[3], "c_min": m[4]}
        ref[t] = _entry(*m)
    models["uniq_floor"] = floor
    path().parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(models, path())
    write_json(REFERENCE, {"features": v11core.SHARES, "tools": tools, "uniq_floor": floor,
                           "uniq_sources": uniq_sources, "uniq_missing": missing, "models": ref})
    print(f"uniqueness floor {floor} from min {float(np.min(allv)):.3f} over {uniq_sources}; missing dev tunnels: {missing}")
    return models


def load():
    models = joblib.load(path())
    ref = json.loads(REFERENCE.read_text(encoding="utf-8"))
    got = {k: _entry(v["model"], v["alert"], v["doubt"], v["s_min"], v["c_min"]) for k, v in models.items() if k != "uniq_floor"}
    if json.loads(json.dumps(got)) != ref["models"] or ref["uniq_floor"] != models["uniq_floor"]:
        raise SystemExit("the final layer of v12 does not match its reference; stop")
    return models


class FinalV12:
    def __init__(self, models=None):
        self.models = models or load()
        self.floor = self.models["uniq_floor"]
        self.eng = FinalV8()

    def levels(self, ev, t0, det, which="main", baseline=None, downgrade=True):
        ev = ev.reset_index(drop=True)
        u, L8, level, limit = self.eng.levels(ev, t0, det, None, None, baseline)
        m = self.models[which]
        t0q = float(ev["ts"].min())
        q = v11core.qshares(ev)
        npw = core.nonplain_per_window(ev, t0q)
        best = np.full(len(u), -np.inf)
        if len(q):
            qj = q.merge(npw[["src", "dom", "w10", "nonplain_share", "nonplain_count"]], on=["src", "dom", "w10"], how="left").fillna({"nonplain_share": 0.0, "nonplain_count": 0.0})
            s = m["model"].score(qj[v11core.SHARES].to_numpy(float))
            below = (qj["nonplain_share"].to_numpy() < m["s_min"]) | (qj["nonplain_count"].to_numpy() < m["c_min"])
            s = np.where(below, -np.inf, s)
            at = pd.MultiIndex.from_frame(u[["src", "name", "hour"]]).get_indexer(
                pd.MultiIndex.from_frame(qj.rename(columns={"dom": "name"})[["src", "name", "hour"]]))
            k = at >= 0
            best = v8core.unit_max(at[k], s[k], len(u))
        qlevel = np.where(u["name"].isin(det["whitelist"]), v8core.NO, v10core.levels(best, m["alert"], m["doubt"]))

        # v6 within-window uniqueness gate: downgrade MALICIOUS -> REVIEW (or suppress when downgrade=False)
        six = L8[:, 1].copy()
        uq = core.unit_uniqueness(ev, t0q)
        uval = u[["src", "name", "hour"]].merge(uq, on=["src", "name", "hour"], how="left")["uniqueness"].to_numpy()
        low = np.nan_to_num(uval, nan=1.0) < self.floor
        hit = (six == v8core.ALERT) & low
        six = np.where(hit, (v8core.WEAK if downgrade else v8core.NO), six)

        # scope filter: a name that cannot leave the network by standard is forced BENIGN
        insc = core.scope_mask(u["name"].to_numpy())
        v3col = np.where(insc, L8[:, 0], v8core.NO)
        six = np.where(insc, six, v8core.NO)
        qlevel = np.where(insc, qlevel, v8core.NO)
        return u, np.column_stack([v3col, six, qlevel]), level, limit

    @staticmethod
    def decide(L):
        return {m: v8core.decide(L[:, list(k)]) for m, k in METHODS.items()}


if __name__ == "__main__":
    from src.v12.final import fit
    fit()
    print(REFERENCE.read_text(encoding="utf-8"))
