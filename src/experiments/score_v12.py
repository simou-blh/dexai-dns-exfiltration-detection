"""v12 before/after evaluation against the pre-registered dev pass conditions (docs/v12_dev_pass_conditions.md).

Decisive data that needs no pcap re-read: the two CTU devices (C1 false alarms, C3 review budget), the closed
lab (C2 per-tool detection, leave-one-tool-out), and a padding-evasion check. Dev tunnel gate-safety is read
from the extracted dev-name parquets (no v3 corpus needed): are any dev tunnels out of scope or below the
uniqueness floor (which would drop their detection)? v11 is the before, v12 the after. Counts/rates only here
for the lab; CTU names were already shown as development data in the diagnosis.

    python -I scripts/run_isolated.py src.experiments.score_v12
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.build_dev_names import dev_dir
from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.data.inspect_quality import OUT_DIR
from src.experiments.score_ctu_v11 import unit_labels
from src.live.engine import detectors
from src.v4.longwin import HOUR, registered_domain
from src.v5.core import baseline_hours
from src.v7 import core as lv
from src.v8 import core
from src.v11.final import FinalV11
from src.v12 import core as v12core
from src.v12.final import FinalV12

DEVICES = ["Windows7AD", "iPhone-Xs"]
DAYSEC = 24 * HOUR


def review_per_src_day(u, dec_v, benign, t0):
    """Max REVIEW units per source per calendar day over benign units."""
    rv = benign & (dec_v == core.REVIEW)
    if not rv.any():
        return 0
    day = ((u["hour"].to_numpy() * HOUR + t0) // DAYSEC).astype(int)
    g = pd.DataFrame({"src": u["src"].to_numpy()[rv], "day": day[rv]}).groupby(["src", "day"]).size()
    return int(g.max())


def ctu():
    fv11, fv12, det = FinalV11(), FinalV12(), detectors()
    fp, rev, attr = [], [], []
    for device in DEVICES:
        d = pd.read_parquet(ctu_dir() / f"dns_{device}.parquet")
        d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
        ev = d[["ts", "src", "name", "qtype", "label"]].sort_values("ts", kind="stable").reset_index(drop=True)
        t0 = float(ev["ts"].min())
        base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
        evq = ev[["ts", "src", "name", "qtype"]]
        u, L11, _, _ = fv11.levels(evq, t0, det, which="main", baseline=base)
        _, L12, _, _ = fv12.levels(evq, t0, det, which="main", baseline=base)
        cat = unit_labels(ev, t0)
        u = u.merge(cat, on=["src", "name", "hour"], how="left")
        scored = ~u["hour"].isin(base).to_numpy()
        benign = scored & (u["cat"] == "benign").to_numpy()
        for tag, L, fvd in [("v11", L11, fv11), ("v12", L12, fv12)]:
            dec = fvd.decide(L)[("v11" if tag == "v11" else "v12")]
            fp.append({"device": device, "detector": tag, "benign_units": int(benign.sum()),
                       "malicious": int((dec[benign] == core.MALICIOUS).sum()),
                       "review": int((dec[benign] == core.REVIEW).sum()),
                       "mal_rate": round(float((dec[benign] == core.MALICIOUS).mean()), 5)})
            rev.append({"device": device, "detector": tag, "max_review_per_src_day": review_per_src_day(u, dec, benign, t0)})
        # per-fix attribution on benign units
        insc = v12core.scope_mask(u["name"].to_numpy())
        v11mal = benign & (fv11.decide(L11)["v11"] == core.MALICIOUS)
        attr.append({"device": device, "v11_malicious": int(v11mal.sum()),
                     "removed_by_scope": int((v11mal & ~insc).sum()),
                     "v11_qtype_alert": int((benign & (L11[:, 2] == lv.ALERT)).sum()),
                     "v12_qtype_alert": int((benign & (L12[:, 2] == lv.ALERT)).sum()),
                     "v11_v6_alert": int((benign & (L11[:, 1] == lv.ALERT)).sum()),
                     "v12_v6_alert": int((benign & (L12[:, 1] == lv.ALERT)).sum())})
    return pd.DataFrame(fp), pd.DataFrame(rev), pd.DataFrame(attr)


def lab():
    fv11, fv12, det = FinalV11(), FinalV12(), detectors()
    d = load_log(lab_dir() / "collector.csv")
    man = load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"]
    out = []
    for r in man.itertuples():
        if r.run % 2 != 0:
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)][["ts", "src_id", "name", "qtype"]].rename(columns={"src_id": "src"}).reset_index(drop=True)
        if len(ev) < v12core.MIN_Q:
            continue
        t0 = float(ev["ts"].min())
        base = np.unique(((ev["ts"] - t0) // HOUR).astype(int))
        _, L11, _, _ = fv11.levels(ev, t0, det, which=r.tool, baseline=base)
        _, L12, _, _ = fv12.levels(ev, t0, det, which=r.tool, baseline=base)
        row = {"run": r.run, "tool": r.tool,
               "v11": int((fv11.decide(L11)["v11"] == core.MALICIOUS).any()),
               "v12": int((fv12.decide(L12)["v12"] == core.MALICIOUS).any())}
        out.append(row)
    t = pd.DataFrame(out)
    share = t.groupby("tool")[["v11", "v12"]].mean().round(3) if len(t) else pd.DataFrame()
    # lab benign
    ben = d[d["role"] == "benign"][["ts", "src_id", "name", "qtype"]].rename(columns={"src_id": "src"}).reset_index(drop=True)
    t0 = float(ben["ts"].min())
    base = baseline_hours(np.unique(((ben["ts"] - t0) // HOUR).astype(int)))
    u, L11b, _, _ = fv11.levels(ben, t0, det, which="main", baseline=base)
    _, L12b, _, _ = fv12.levels(ben, t0, det, which="main", baseline=base)
    sc = ~u["hour"].isin(base).to_numpy()
    benfp = pd.DataFrame([{"method": "v11", "units": int(sc.sum()), "malicious": int((fv11.decide(L11b)["v11"][sc] == core.MALICIOUS).sum()), "review": int((fv11.decide(L11b)["v11"][sc] == core.REVIEW).sum())},
                          {"method": "v12", "units": int(sc.sum()), "malicious": int((fv12.decide(L12b)["v12"][sc] == core.MALICIOUS).sum()), "review": int((fv12.decide(L12b)["v12"][sc] == core.REVIEW).sum())}])
    return t, share, benfp


def dev_tunnel_safety(floor):
    """Would scope or the uniqueness gate drop any dev tunnel? Read from extracted dev-name parquets."""
    rows = []
    for net in ("Tu", "GraphTunnel", "Korving", "UFU"):
        p = dev_dir() / f"{net}.parquet"
        if not p.exists():
            rows.append({"net": net, "status": "NOT EXTRACTED"})
            continue
        import pyarrow.compute as pc
        import pyarrow.dataset as ds
        ev = ds.dataset(p).to_table(columns=["ts", "src", "name", "tool"], filter=(pc.field("tool") != "benign")).to_pandas()
        if not len(ev):
            rows.append({"net": net, "status": "no tunnel rows"})
            continue
        for tool, g in ev.groupby("tool"):
            uq = v12core.unit_uniqueness(g.reset_index(drop=True), float(g["ts"].min()))
            dom = [registered_domain(n)[1] for n in g["name"]]
            oos = int(np.sum([v12core.out_of_scope(x) for x in set(dom)]))
            rows.append({"net": net, "tool": tool, "units": len(uq),
                         "units_below_uniq_floor": int((uq["uniqueness"] < floor).sum()),
                         "distinct_domains_out_of_scope": oos})
    return pd.DataFrame(rows)


def padding_evasion():
    """A tunnel unit padded with repeated benign names: where does the verdict land under v11 and v12?"""
    fv11, fv12, det = FinalV11(), FinalV12(), detectors()
    rng = np.random.default_rng(42)
    verdict = lambda dec, k: ("MALICIOUS" if (dec[k] == core.MALICIOUS).any() else "REVIEW" if (dec[k] == core.REVIEW).any() else "BENIGN")
    rows = []
    for pad in (0, 50, 200, 500):
        # hour 0: benign history for the domain (so v6 has a baseline); hour 1: 30 unique TXT tunnel names
        # diluted with `pad` repeats of one benign A name under the SAME registered domain (same unit).
        base_q = [(f"host{i}.tunnel.example", "A") for i in range(8)]
        h0 = pd.DataFrame({"ts": np.linspace(0, 3500, len(base_q)), "src": 0, "name": [x[0] for x in base_q], "qtype": [x[1] for x in base_q]})
        tun = [(f"{rng.integers(1e9):08x}{rng.integers(1e9):08x}.tunnel.example", "TXT") for _ in range(30)]
        padq = [("static.tunnel.example", "A")] * pad
        q = tun + padq
        h1 = pd.DataFrame({"ts": 3600 + np.arange(len(q), dtype=float) * 2.0, "src": 0, "name": [x[0] for x in q], "qtype": [x[1] for x in q]})
        ev = pd.concat([h0, h1], ignore_index=True)
        t0 = 0.0
        hrs = np.unique((ev["ts"] // HOUR).astype(int))
        bl = baseline_hours(hrs)
        u, L11, _, _ = fv11.levels(ev, t0, det, which="main", baseline=bl)
        _, L12, _, _ = fv12.levels(ev, t0, det, which="main", baseline=bl)
        sc = ~u["hour"].isin(bl).to_numpy()
        d11, d12 = fv11.decide(L11)["v11"], fv12.decide(L12)["v12"]
        uq = v12core.unit_uniqueness(ev, t0).set_index(["src", "name", "hour"])
        key = (0, "tunnel.example", 1)
        rows.append({"benign_padding": pad, "tunnel_queries": 30,
                     "unit_uniqueness": round(float(uq.loc[key, "uniqueness"]) if key in uq.index else np.nan, 3),
                     "v11_scored": verdict({"v11": d11[sc]}, "v11"), "v12_scored": verdict({"v12": d12[sc]}, "v12")})
    return pd.DataFrame(rows)


def main():
    fp, rev, attr = ctu()
    det_tbl, share, benfp = lab()
    floor = FinalV12().floor
    safety = dev_tunnel_safety(floor)
    pad = padding_evasion()

    fp.to_csv(OUT_DIR / "v12_ctu_fp.csv", index=False)
    rev.to_csv(OUT_DIR / "v12_review_per_src_day.csv", index=False)
    attr.to_csv(OUT_DIR / "v12_attribution.csv", index=False)
    det_tbl.to_csv(OUT_DIR / "v12_lab_detection.csv", index=False)
    benfp.to_csv(OUT_DIR / "v12_lab_fp.csv", index=False)
    safety.to_csv(OUT_DIR / "v12_dev_tunnel_safety.csv", index=False)
    pad.to_csv(OUT_DIR / "v12_padding_evasion.csv", index=False)

    print(f"\nuniqueness floor = {floor}")
    print("\n== C1 false alarms on CTU (v11 before, v12 after) ==\n", fp.to_string(index=False))
    print("\n== C3 max REVIEW per source per day on CTU ==\n", rev.to_string(index=False))
    print("\n== per-fix attribution on benign CTU units ==\n", attr.to_string(index=False))
    print("\n== C2 lab per-tool detection (held-out even runs, leave-one-tool-out; MALICIOUS share) ==\n", share.to_string())
    print("\n== lab benign false positives ==\n", benfp.to_string(index=False))
    print("\n== dev tunnel gate-safety (units dropped by the uniqueness floor or scope) ==\n", safety.to_string(index=False))
    print("\n== padding-evasion test ==\n", pad.to_string(index=False))


if __name__ == "__main__":
    main()
