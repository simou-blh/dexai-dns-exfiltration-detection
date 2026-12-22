"""v13 before/after evaluation on HELD-OUT data (docs/v13_dev_pass_conditions.md).

- CTU devices: score the full stream (v6 keeps its early-day baseline) but report C1/C3 on the LATER days only
  (the query-type layer was calibrated on the earlier days). Earlier-day numbers are printed separately.
- Lab: C2 on the held-out even runs, leave-one-tool-out (v11 vs v13).
- Dev query-type layer: C1/C3 on the LATER half of each network's benign windows (the earlier half calibrated
  the layer); detection on the tunnel windows. v6 is frozen and suppression-only, so v13 v6 <= v11 v6.
- Dev tunnel safety: does scope or the plain floor drop any dev tunnel unit?
- Padding evasion (reported as a limitation of the plain floor).

    python -I scripts/run_isolated.py src.experiments.score_v13
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments.score_ctu_v11 import unit_labels
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v7 import core as lv
from src.v8 import core
from src.v11 import core as v11core
from src.v11.final import FinalV11, load as load_v11
from src.v13 import core as v13core
from src.v13.final import CTU_EARLY, FinalV13, dev_benign_split

DAYSEC = 24 * HOUR
CTU_LATE = ("2023-02-24", "2023-02-25", "2023-02-26")


def unit_day(u, t0):
    return pd.to_datetime((u["hour"].to_numpy() * HOUR + t0), unit="s").strftime("%Y-%m-%d")


def rev_per_src_day(u, dec_v, mask, t0):
    rv = mask & (dec_v == core.REVIEW)
    if not rv.any():
        return 0
    day = ((u["hour"].to_numpy() * HOUR + t0) // DAYSEC).astype(int)
    return int(pd.DataFrame({"s": u["src"].to_numpy()[rv], "d": day[rv]}).groupby(["s", "d"]).size().max())


def ctu():
    fv11, fv13, det = FinalV11(), FinalV13(), detectors()
    fp, rev = [], []
    for device in ("Windows7AD", "iPhone-Xs"):
        d = pd.read_parquet(ctu_dir() / f"dns_{device}.parquet")
        d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
        ev = d[["ts", "src", "name", "qtype", "label"]].sort_values("ts", kind="stable").reset_index(drop=True)
        t0 = float(ev["ts"].min())
        base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
        evq = ev[["ts", "src", "name", "qtype"]]
        u, L11, _, _ = fv11.levels(evq, t0, det, which="main", baseline=base)
        _, L13, _, _ = fv13.levels(evq, t0, det, which="main", baseline=base)
        u = u.merge(unit_labels(ev, t0), on=["src", "name", "hour"], how="left")
        scored = ~u["hour"].isin(base).to_numpy()
        benign = scored & (u["cat"] == "benign").to_numpy()
        day = unit_day(u, t0)
        for span, dmask in [("fit(early)", np.isin(day, CTU_EARLY)), ("heldout(late)", np.isin(day, CTU_LATE))]:
            b = benign & dmask
            for tag, L, fvd, key in [("v11", L11, fv11, "v11"), ("v13", L13, fv13, "v13")]:
                dec = fvd.decide(L)[key]
                fp.append({"device": device, "span": span, "detector": tag, "benign_units": int(b.sum()),
                           "malicious": int((dec[b] == core.MALICIOUS).sum()), "review": int((dec[b] == core.REVIEW).sum()),
                           "mal_rate": round(float((dec[b] == core.MALICIOUS).mean()) if b.any() else 0.0, 5)})
                rev.append({"device": device, "span": span, "detector": tag, "max_review_per_src_day": rev_per_src_day(u, dec, b, t0)})
    return pd.DataFrame(fp), pd.DataFrame(rev)


def lab():
    from src.data.build_lab_events import lab_dir, load_log, load_manifest
    fv11, fv13, det = FinalV11(), FinalV13(), detectors()
    d = load_log(lab_dir() / "collector.csv")
    man = load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"]
    out = []
    for r in man.itertuples():
        if r.run % 2 != 0:
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)][["ts", "src_id", "name", "qtype"]].rename(columns={"src_id": "src"}).reset_index(drop=True)
        if len(ev) < v13core.MIN_Q:
            continue
        t0 = float(ev["ts"].min())
        base = np.unique(((ev["ts"] - t0) // HOUR).astype(int))
        _, L11, _, _ = fv11.levels(ev, t0, det, which=r.tool, baseline=base)
        _, L13, _, _ = fv13.levels(ev, t0, det, which=r.tool, baseline=base)
        out.append({"run": r.run, "tool": r.tool,
                    "v11": int((fv11.decide(L11)["v11"] == core.MALICIOUS).any()),
                    "v13": int((fv13.decide(L13)["v13"] == core.MALICIOUS).any())})
    t = pd.DataFrame(out)
    return t.groupby("tool")[["v11", "v13"]].mean().round(3) if len(t) else pd.DataFrame()


def dev_qtype_heldout():
    """Query-type FP on the LATER half of each dev network's benign windows (held out); v11 vs v13."""
    m11, m13 = load_v11()["main"], FinalV13().models["main"]
    rec = pd.read_parquet(ROOT / load_config()["paths"]["processed_dir"] / "v7" / "records.parquet")
    rec = rec[rec[v11core.SHARES].notna().all(axis=1)].copy()
    rec["nonplain_share"] = rec["share_other"]
    rec["nonplain_count"] = (rec["nonplain_share"] * rec["queries"]).round()
    early = dev_benign_split(rec)
    rows = []
    for net, g in rec[rec["tool"] == "benign"].groupby("net"):
        g = g.sort_values(["capture", "w"]).reset_index(drop=True)
        late = g.iloc[len(g) // 2:]
        if not len(late):
            continue
        X = late[v11core.SHARES].to_numpy(float)
        below = (late["nonplain_share"].to_numpy() < m13["s_min"]) | (late["nonplain_count"].to_numpy() < m13["c_min"])
        s13 = np.where(below, -np.inf, m13["model"].score(X))
        s11 = m11["model"].score(X)
        rows.append({"net": net, "heldout_benign_windows": len(late),
                     "v11_qtype_alert%": round(100 * float((s11 >= m11["alert"]).mean()), 3),
                     "v13_qtype_alert%": round(100 * float((s13 >= m13["alert"]).mean()), 3),
                     "v13_qtype_review%": round(100 * float(((s13 >= min(m13["doubt"], m13["alert"])) & (s13 < m13["alert"])).mean()), 3)})
    return pd.DataFrame(rows)


def dev_tunnel_safety(floor):
    import pyarrow.compute as pc
    import pyarrow.dataset as ds
    from src.data.build_dev_names import dev_dir
    rows = []
    for net in ("Tu", "GraphTunnel", "Korving", "UFU"):
        p = dev_dir() / f"{net}.parquet"
        if not p.exists():
            rows.append({"net": net, "status": "NOT EXTRACTED"})
            continue
        ev = ds.dataset(p).to_table(columns=["ts", "src", "name", "tool"], filter=(pc.field("tool") != "benign")).to_pandas()
        for tool, g in ev.groupby("tool"):
            g = g.reset_index(drop=True)
            t0 = float(g["ts"].min())
            uq = v13core.unit_uniqueness(g, t0)
            sc = v13core.unit_scope(g, t0)
            rows.append({"net": net, "tool": tool, "units": len(uq),
                         "units_below_floor": int((uq["uniqueness"] < floor).sum()),
                         "units_out_of_scope": int((~sc["in_scope"]).sum())})
        del ev
    return pd.DataFrame(rows)


def padding_evasion():
    from src.data.build_lab_events import lab_dir, load_log, load_manifest
    fv13, det = FinalV13(), detectors()
    rng = np.random.default_rng(42)
    verdict = lambda dec, k, sc: ("MALICIOUS" if (dec[k][sc] == core.MALICIOUS).any() else "REVIEW" if (dec[k][sc] == core.REVIEW).any() else "BENIGN")
    rows = []
    for pad in (0, 50, 200, 500):
        base_q = [(f"host{i}.tunnel.example", "A") for i in range(8)]
        h0 = pd.DataFrame({"ts": np.linspace(0, 3500, len(base_q)), "src": 0, "name": [x[0] for x in base_q], "qtype": [x[1] for x in base_q]})
        tun = [(f"{rng.integers(1e9):08x}{rng.integers(1e9):08x}.tunnel.example", "TXT") for _ in range(30)]
        padq = [("static.tunnel.example", "A")] * pad
        q = tun + padq
        h1 = pd.DataFrame({"ts": 3600 + np.arange(len(q), dtype=float) * 2.0, "src": 0, "name": [x[0] for x in q], "qtype": [x[1] for x in q]})
        ev = pd.concat([h0, h1], ignore_index=True)
        bl = baseline_hours(np.unique((ev["ts"] // HOUR).astype(int)))
        u, L13, _, _ = fv13.levels(ev, 0.0, det, which="main", baseline=bl)
        sc = ~u["hour"].isin(bl).to_numpy()
        uq = v13core.unit_uniqueness(ev, 0.0).set_index(["src", "name", "hour"])
        key = (0, "tunnel.example", 1)
        rows.append({"benign_padding": pad, "tunnel_queries": 30,
                     "unit_uniqueness": round(float(uq.loc[key, "uniqueness"]) if key in uq.index else np.nan, 3),
                     "v13_scored": verdict(fv13.decide(L13), "v13", sc)})
    return pd.DataFrame(rows)


def main():
    floor = FinalV13().floor
    # decisive, corpus-heavy first; save + print before the data-heavy dev steps
    fp, rev = ctu()
    share = lab()
    pad = padding_evasion()
    fp.to_csv(OUT_DIR / "v13_ctu_fp.csv", index=False)
    rev.to_csv(OUT_DIR / "v13_review_per_src_day.csv", index=False)
    share.to_csv(OUT_DIR / "v13_lab_detection.csv")
    pad.to_csv(OUT_DIR / "v13_padding_evasion.csv", index=False)
    print(f"\nv6 plain uniqueness floor = {floor}", flush=True)
    print("\n== C1 CTU false alarms, fit(early) vs heldout(late) days ==\n", fp.to_string(index=False), flush=True)
    print("\n== C3 CTU max REVIEW per source per day ==\n", rev.to_string(index=False), flush=True)
    print("\n== C2 lab per-tool detection (held-out even runs; MALICIOUS share) ==\n", share.to_string(), flush=True)
    print("\n== padding-evasion (plain floor; expected to reach BENIGN as padding grows) ==\n", pad.to_string(index=False), flush=True)
    devq = dev_qtype_heldout()
    devq.to_csv(OUT_DIR / "v13_dev_qtype_heldout.csv", index=False)
    print("\n== dev query-type FP on HELD-OUT later-half benign windows ==\n", devq.to_string(index=False), flush=True)
    safety = dev_tunnel_safety(floor)
    safety.to_csv(OUT_DIR / "v13_dev_tunnel_safety.csv", index=False)
    print("\n== dev tunnel safety (units dropped by plain floor or scope) ==\n", safety.to_string(index=False), flush=True)


if __name__ == "__main__":
    main()
