"""The final detector v13 (last attempt): frozen v3 + v6 + v11 + v12 unchanged, wrapped with the three changes
of docs/v13_dev_pass_conditions.md. Fitted once on the training half + CTU earlier days; frozen only if the
pre-registered gates pass on held-out data (checked by src/experiments/score_v13.py).

Models in data/processed/v13/final.joblib (git-ignored); reference in results/tables/v13_final_reference.json.

    python -I scripts/run_isolated.py src.v13.final
"""
import json

import joblib
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.build_dev_names import dev_dir
from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.data.build_v6_tables import benign_units
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.pipeline import write_json
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v6 import core as v6core
from src.v6.final import FinalV6
from src.v8 import core as v8core
from src.v8.final import FinalV8
from src.v10 import core as v10core
from src.v11 import core as v11core
from src.v11.final import PROBE
from src.v13 import core

METHODS = {"v3": (0,), "v6": (1,), "v3+v6": (0, 1), "qtype layer": (2,), "v13": (0, 1, 2)}
REFERENCE = OUT_DIR / "v13_final_reference.json"
CTU_EARLY = ("2023-02-20", "2023-02-21", "2023-02-22", "2023-02-23")   # fit; later days (24-26) are held out
CTU_DEVICES = ("Windows7AD", "iPhone-Xs")
UFU_BASELINE_CAPTURES = ("File01_Do53_Benign",)                         # first-day benign, to bound memory


def path():
    return ROOT / load_config()["paths"]["processed_dir"] / "v13" / "final.joblib"


def _rows(ev):
    """Share rows + non-plain (share, count) for an event slice (ts, src, name, qtype)."""
    t0 = float(ev["ts"].min())
    q = v11core.qshares(ev)
    npw = core.nonplain_per_window(ev, t0)
    return q.merge(npw[["src", "dom", "w10", "nonplain_share", "nonplain_count"]], on=["src", "dom", "w10"], how="left")


def ctu_benign_rows(device, days):
    d = pd.read_parquet(ctu_dir() / f"dns_{device}.parquet")
    d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-") & (d["label"] == "Benign") & (d["day"].isin(days))]
    if not len(d):
        return pd.DataFrame(columns=[*v11core.SHARES, "nonplain_share", "nonplain_count"])
    ev = d[["ts", "src", "name", "qtype"]].astype({"qtype": str}).sort_values("ts").reset_index(drop=True)
    return _rows(ev)[[*v11core.SHARES, "nonplain_share", "nonplain_count"]]


def dev_benign_split(rec):
    """Earlier half of each dev network's benign windows (for calibration). Returns earlier-half rows per net.

    The later half is the held-out eval set (src/experiments/score_v13.py recomputes the same split).
    """
    out = {}
    for net, g in rec[rec["tool"] == "benign"].groupby("net"):
        g = g.sort_values(["capture", "w"]).reset_index(drop=True)
        out[f"dev:{net}"] = g.iloc[: len(g) // 2]
    return out


def training():
    """Tunnel rows (shares+tool+nonplain) and benign rows per part, with AD-style benign (CTU early) added."""
    rec = pd.read_parquet(ROOT / load_config()["paths"]["processed_dir"] / "v7" / "records.parquet")
    rec = rec[rec[v11core.SHARES].notna().all(axis=1)].copy()
    rec["nonplain_share"] = rec["share_other"]
    rec["nonplain_count"] = (rec["nonplain_share"] * rec["queries"]).round()
    keep = [*v11core.SHARES, "nonplain_share", "nonplain_count"]
    pos = [rec[rec["tool"] != "benign"][[*keep, "tool"]].copy()]
    neg = {k: g[keep].copy() for k, g in dev_benign_split(rec).items()}
    d, man = load_log(lab_dir() / "collector.csv"), load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"].rename(columns={"src_id": "src"})
    for r in man.itertuples():
        if r.run % 2 == 0:
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)]
        if len(ev) >= core.MIN_Q:
            q = _rows(ev)
            if len(q):
                pos.append(q[keep].assign(tool=r.tool))
    ben = d[d["role"] == "benign"].rename(columns={"src_id": "src"})
    neg["lab_benign"] = _rows(ben)[keep]
    for dev in CTU_DEVICES:                                   # AD-style benign, earlier days only
        neg[f"ctu_early:{dev}"] = ctu_benign_rows(dev, CTU_EARLY)
    return pd.concat(pos, ignore_index=True), neg


def _v6_alert_uniqueness(ev, rule, whitelist, base_ev=None):
    """Within-unit uniqueness of the units of `ev` that frozen v6 ALERTS on, limit from base_ev (or ev's baseline)."""
    ev = ev.reset_index(drop=True)
    t0 = float(ev["ts"].min())
    u, h = benign_units(ev, t0)
    src_fac = pd.factorize(ev["src"])[0]
    bev = ev if base_ev is None else base_ev.reset_index(drop=True)
    bu, bh = benign_units(bev, float(bev["ts"].min()))
    base = baseline_hours(bh if base_ev is not None else h)
    first = bu[bu["hour"].isin(base)] if len(base) else bu
    level = v6core.limits(first[~first["n_24"].isna()]) if len(first) else dict(v6core.FLOOR)
    pair = u.groupby(["src", "name"]).ngroup().to_numpy()
    alert = v6core.alerts(u, pair, level, rule, whitelist)
    if not alert.any():
        return np.array([])
    uq = core.unit_uniqueness(ev, t0).set_index(["src", "name", "hour"])
    a = u.loc[alert, ["src", "name", "hour"]]
    return uq.reindex(pd.MultiIndex.from_frame(a))["uniqueness"].dropna().to_numpy()


def v6_floor():
    """Plain floor from the training-half tunnel units that v6 actually alerts on (dev tunnels + odd lab runs)."""
    six = FinalV6()
    six.check()
    rule, whitelist = six.rule, six.whitelist
    vals, sources = [], []
    # dev tunnels, each network judged against its own benign baseline limit
    for net in ("Tu", "GraphTunnel", "Korving", "UFU"):
        p = dev_dir() / f"{net}.parquet"
        if not p.exists():
            continue
        import pyarrow.compute as pc
        import pyarrow.dataset as ds
        ds_net = ds.dataset(p)
        tun = ds_net.to_table(columns=["ts", "src", "name"], filter=(pc.field("tool") != "benign")).to_pandas()
        bfilter = (pc.field("tool") == "benign")
        if net == "UFU":
            bfilter = bfilter & pc.field("capture").isin(list(UFU_BASELINE_CAPTURES))
        ben = ds_net.to_table(columns=["ts", "src", "name"], filter=bfilter).to_pandas()
        if len(tun) >= core.MIN_Q and len(ben):
            v = _v6_alert_uniqueness(tun, rule, whitelist, base_ev=ben)
            if len(v):
                vals.append(v)
                sources.append(f"dev:{net}({len(v)})")
        del tun, ben
    # lab odd runs, against the lab benign baseline
    d, man = load_log(lab_dir() / "collector.csv"), load_manifest(lab_dir() / "manifest.jsonl")
    labben = d[d["role"] == "benign"].rename(columns={"src_id": "src"})
    inf = d[d["role"] == "infected"].rename(columns={"src_id": "src"})
    for r in man.itertuples():
        if r.run % 2 == 0:
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)]
        if len(ev) >= core.MIN_Q:
            v = _v6_alert_uniqueness(ev, rule, whitelist, base_ev=labben)
            if len(v):
                vals.append(v)
                sources.append(f"lab:{r.tool}({len(v)})")
    allv = np.concatenate(vals) if vals else np.array([1.0])
    m = float(np.min(allv))
    floor = round(max(np.floor((m - 1e-9) / 0.05) * 0.05, 0.0), 2)
    return floor, m, sources


def _fit_one(tunnels, neg, mask):
    pos_sh = tunnels.loc[mask, v11core.SHARES].to_numpy(float)
    pos_np = tunnels.loc[mask, ["nonplain_share", "nonplain_count"]].to_numpy(float)
    parts = {n: g[v11core.SHARES].to_numpy(float) for n, g in neg.items() if len(g)}
    neg_all = np.vstack(list(parts.values()))
    neg_np = np.vstack([g[["nonplain_share", "nonplain_count"]].to_numpy(float) for g in neg.values() if len(g)])
    return core.fit_layer(pos_sh, neg_all, parts, pos_np, neg_np)


def _entry(model, alert, doubt, s_min, c_min):
    return {"cols": model.cols, "alert": round(alert, 9), "doubt": round(doubt, 9),
            "s_min": round(s_min, 9), "c_min": round(c_min, 6),
            "probe": [round(float(v), 9) for v in model.score(PROBE)]}


def fit():
    if REFERENCE.exists():
        raise SystemExit("v13 is fitted once; its reference already exists")
    tunnels, neg = training()
    tools = sorted(tunnels["tool"].unique())
    floor, fmin, fsrc = v6_floor()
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
                           "uniq_floor_min_alerting": round(fmin, 6), "uniq_floor_sources": fsrc,
                           "ctu_fit_days": list(CTU_EARLY), "calibration_benign": sorted(neg.keys()), "models": ref})
    print(f"v6 plain uniqueness floor = {floor} (min over v6-alerting training tunnel units = {fmin:.3f})")
    print(f"sources: {fsrc}")
    print(f"calibration benign parts: {sorted(neg.keys())}")
    return models


def load():
    models = joblib.load(path())
    ref = json.loads(REFERENCE.read_text(encoding="utf-8"))
    got = {k: _entry(v["model"], v["alert"], v["doubt"], v["s_min"], v["c_min"]) for k, v in models.items() if k != "uniq_floor"}
    if json.loads(json.dumps(got)) != ref["models"] or ref["uniq_floor"] != models["uniq_floor"]:
        raise SystemExit("the final layer of v13 does not match its reference; stop")
    return models


class FinalV13:
    def __init__(self, models=None):
        self.models = models or load()
        self.floor = self.models["uniq_floor"]
        self.eng = FinalV8()

    def levels(self, ev, t0, det, which="main", baseline=None):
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

        # v6 PLAIN uniqueness floor: a v6 MALICIOUS unit below the floor is suppressed to BENIGN (no downgrade)
        six = L8[:, 1].copy()
        uq = core.unit_uniqueness(ev, t0q)
        uval = u[["src", "name", "hour"]].merge(uq, on=["src", "name", "hour"], how="left")["uniqueness"].to_numpy()
        low = np.nan_to_num(uval, nan=1.0) < self.floor
        six = np.where((six == v8core.ALERT) & low, v8core.NO, six)

        # scope decided from the RAW query names: keep a unit with any routable name
        sc = core.unit_scope(ev, t0q)
        insc = u[["src", "name", "hour"]].merge(sc, on=["src", "name", "hour"], how="left")["in_scope"].fillna(True).to_numpy().astype(bool)
        v3col = np.where(insc, L8[:, 0], v8core.NO)
        six = np.where(insc, six, v8core.NO)
        qlevel = np.where(insc, qlevel, v8core.NO)
        return u, np.column_stack([v3col, six, qlevel]), level, limit

    @staticmethod
    def decide(L):
        return {m: v8core.decide(L[:, list(k)]) for m, k in METHODS.items()}


if __name__ == "__main__":
    from src.v13.final import fit
    fit()
    print(REFERENCE.read_text(encoding="utf-8"))
