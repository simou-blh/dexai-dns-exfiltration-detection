"""v14 development-pass evaluation (pre-registered: docs/v14_dev_pass_conditions.md).

Scores frozen v13 and the three candidate v14 REVIEW rules (a, b, c) on development data only --
the four CTU devices, the dev tunnels, and lab test 1 -- and reports D1 (max REVIEW/src-day <= 3 on
all four devices), D2 (MALICIOUS FP < 1% each, held-out days for the two fitted devices), D3 (no
MALICIOUS lost vs v13) and D4 (tunnel units dropping REVIEW->BENIGN). No blind data, no Windows7full-3.

    python -I scripts/run_isolated.py src.experiments.score_v14_dev
"""
import numpy as np
import pandas as pd
import pyarrow.compute as pc
import pyarrow.dataset as ds

from src.data.build_ctu_sme11 import ctu_dir
from src.data.build_dev_names import dev_dir
from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.data.inspect_quality import OUT_DIR
from src.experiments.score_ctu_v11 import unit_labels
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v8 import core
from src.experiments.score_v13 import CTU_LATE, unit_day
from src.v13 import core as v13core
from src.v13.final import FinalV13
from src.v14.final import FinalV14

DAYSEC = 24 * HOUR
RULES = ("a", "b", "c")
CTU_DEVICES = ("Windows7AD", "iPhone-Xs", "Windows7full-2", "Nokia-TA1043-1")
FITTED = ("Windows7AD", "iPhone-Xs")


def rev_per_src_day(u, dec, mask, t0):
    rv = mask & (dec == core.REVIEW)
    if not rv.any():
        return 0
    day = ((u["hour"].to_numpy() * HOUR + t0) // DAYSEC).astype(int)
    return int(pd.DataFrame({"s": u["src"].to_numpy()[rv], "d": day[rv]}).groupby(["s", "d"]).size().max())


def score_all(ev, t0, det, fv13, fv14s, baseline=None):
    """Return u, v13 decisions, and {rule: v14 decisions} reusing one v13 scoring."""
    u, L13, _, _ = fv13.levels(ev, t0, det, which="main", baseline=baseline)
    sc = v13core.unit_scope(ev, float(ev["ts"].min()))
    insc = u[["src", "name", "hour"]].merge(sc, on=["src", "name", "hour"], how="left")["in_scope"].fillna(True).to_numpy().astype(bool)
    dec13 = fv13.decide(L13)["v13"]
    dec14 = {}
    for r, fv in fv14s.items():
        ql = fv._qtype_column(ev.reset_index(drop=True), u, det, "main")
        ql = np.where(insc, ql, core.NO)
        L14 = np.column_stack([L13[:, 0], L13[:, 1], ql])
        dec14[r] = fv.decide(L14)["v13"]
    return u, dec13, dec14


def main():
    det = detectors()
    fv13 = FinalV13()
    fv14s = {r: FinalV14(rule=r) for r in RULES}
    d1 = {r: {} for r in RULES}
    d1["v13"] = {}
    d2 = {r: {} for r in RULES}
    d2["v13"] = {}
    lost_mal = {r: 0 for r in RULES}
    tun_rev_to_ben = {r: [] for r in RULES}

    # ---- CTU devices: D1 (REVIEW/src-day) and D2 (MALICIOUS FP) ----
    for dev in CTU_DEVICES:
        p = ctu_dir() / f"dns_{dev}.parquet"
        if not p.exists():
            print(f"[warn] {dev} parquet missing; skipped")
            continue
        d = pd.read_parquet(p)
        d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
        ev = d[["ts", "src", "name", "qtype", "label", "day"]].sort_values("ts", kind="stable").reset_index(drop=True)
        t0 = float(ev["ts"].min())
        evq = ev[["ts", "src", "name", "qtype"]]
        base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
        u, dec13, dec14 = score_all(evq, t0, det, fv13, fv14s, baseline=base)
        u = u.merge(unit_labels(ev, t0), on=["src", "name", "hour"], how="left")
        scored = ~u["hour"].isin(base).to_numpy()
        benign = scored & (u["cat"] == "benign").to_numpy()
        # held-out restriction for the two fitted devices: EXACTLY the protocol's days (CTU_LATE),
        # using unit_day (UTC date from hour*HOUR+t0) -- the same definition as the committed
        # src/experiments/score_v13.py. (Not the parquet 'day' column, which is the capture-local date
        # and is offset by ~1 day at the boundary; using it inflated the denominator.)
        heldout = np.isin(unit_day(u, t0), CTU_LATE) if dev in FITTED else np.ones(len(u), bool)
        d2mask = benign & heldout
        # D3: MALICIOUS identical to v13?
        for r in RULES:
            lost = int(((dec13 == core.MALICIOUS) & (dec14[r] != core.MALICIOUS)).sum())
            lost_mal[r] += lost
            d1[r][dev] = rev_per_src_day(u, dec14[r], benign, t0)
            n = int(d2mask.sum()); mal = int((dec14[r][d2mask] == core.MALICIOUS).sum())
            d2[r][dev] = (mal, n, (mal / n if n else 0.0))
        d1["v13"][dev] = rev_per_src_day(u, dec13, benign, t0)
        n = int(d2mask.sum()); mal = int((dec13[d2mask] == core.MALICIOUS).sum())
        d2["v13"][dev] = (mal, n, (mal / n if n else 0.0))

    # ---- dev tunnels + lab test 1: D3 (no MALICIOUS lost) and D4 (REVIEW->BENIGN) ----
    def tunnel_eval(ev, tag, which, base):
        ev = ev.sort_values("ts").reset_index(drop=True)
        if len(ev) < v13core.MIN_Q:
            return
        t0 = float(ev["ts"].min())
        u, L13, _, _ = fv13.levels(ev[["ts", "src", "name", "qtype"]], t0, det, which=which, baseline=base)
        sc = v13core.unit_scope(ev[["ts", "src", "name", "qtype"]], t0)
        insc = u[["src", "name", "hour"]].merge(sc, on=["src", "name", "hour"], how="left")["in_scope"].fillna(True).to_numpy().astype(bool)
        dec13 = fv13.decide(L13)["v13"]
        for r, fv in fv14s.items():
            ql = fv._qtype_column(ev[["ts", "src", "name", "qtype"]].reset_index(drop=True), u, det, which)
            ql = np.where(insc, ql, core.NO)
            dec = fv.decide(np.column_stack([L13[:, 0], L13[:, 1], ql]))["v13"]
            lost_mal[r] += int(((dec13 == core.MALICIOUS) & (dec != core.MALICIOUS)).sum())
            drop = (dec13 == core.REVIEW) & (dec == core.BENIGN)
            if drop.any():
                for _, row in u[drop][["src", "name", "hour"]].iterrows():
                    tun_rev_to_ben[r].append((tag, int(row["src"]), str(row["name"]), int(row["hour"])))

    for net in ("Tu", "GraphTunnel", "Korving", "UFU"):
        p = dev_dir() / f"{net}.parquet"
        if not p.exists():
            continue
        tun = ds.dataset(p).to_table(columns=["ts", "src", "name", "qtype"], filter=(pc.field("tool") != "benign")).to_pandas()
        t0 = float(tun["ts"].min()) if len(tun) else 0.0
        base = baseline_hours(np.unique(((tun["ts"] - t0) // HOUR).astype(int))) if len(tun) else np.array([])
        tunnel_eval(tun, f"dev:{net}", "main", base)

    # lab test 1: mirror src/experiments/score_v13.lab -- EVEN (held-out) runs, which=tool, all hours as baseline
    dlog, man = load_log(lab_dir() / "collector.csv"), load_manifest(lab_dir() / "manifest.jsonl")
    inf = dlog[dlog["role"] == "infected"].rename(columns={"src_id": "src"})
    for rr in man.itertuples():
        if rr.run % 2 != 0:
            continue
        evl = inf[(inf["ts"] >= rr.window_begin) & (inf["ts"] < rr.window_end)][["ts", "src", "name", "qtype"]]
        if len(evl) < v13core.MIN_Q:
            continue
        t0 = float(evl["ts"].min())
        base = np.unique(((evl["ts"] - t0) // HOUR).astype(int))
        tunnel_eval(evl, f"lab:{rr.tool}:run{rr.run}", rr.tool, base)

    # ---- report ----
    print("\n==== D1: max REVIEW per source-day (limit <= 3) ====")
    hdr = ["detector", *CTU_DEVICES]
    rows = []
    for r in ("v13", *RULES):
        rows.append([("v13" if r == "v13" else f"v14-{r}"), *[d1[r].get(dv, "-") for dv in CTU_DEVICES]])
    print(pd.DataFrame(rows, columns=hdr).to_string(index=False))
    print("\n==== D2: MALICIOUS FP (held-out days for the two fitted devices) ====")
    for r in ("v13", *RULES):
        parts = [f"{dv}={d2[r][dv][0]}/{d2[r][dv][1]}={d2[r][dv][2]:.4%}" for dv in CTU_DEVICES if dv in d2[r]]
        print(("v13" if r == "v13" else f"v14-{r}"), " ", "  ".join(parts))
    print("\n==== D3: MALICIOUS units lost vs v13 (must be 0) ====")
    for r in RULES:
        print(f"v14-{r}: {lost_mal[r]}")
    print("\n==== D4: tunnel units dropping REVIEW->BENIGN ====")
    for r in RULES:
        print(f"v14-{r}: {len(tun_rev_to_ben[r])} units", tun_rev_to_ben[r] if tun_rev_to_ben[r] else "")

    # ---- pass/fail per candidate ----
    print("\n==== candidate pass/fail ====")
    passing = []
    for r in RULES:
        d1ok = all(isinstance(d1[r].get(dv), int) and d1[r][dv] <= 3 for dv in CTU_DEVICES if dv in d1[r])
        d2ok = all(d2[r][dv][2] < 0.01 for dv in CTU_DEVICES if dv in d2[r])
        d3ok = lost_mal[r] == 0
        ok = d1ok and d2ok and d3ok
        print(f"v14-{r}: D1={d1ok} D2={d2ok} D3={d3ok} tunnel_REVIEW_lost={len(tun_rev_to_ben[r])} -> {'PASS' if ok else 'FAIL'}")
        if ok:
            passing.append((r, len(tun_rev_to_ben[r])))
    if passing:
        order = {"c": 0, "a": 1, "b": 2}
        passing.sort(key=lambda x: (x[1], order[x[0]]))
        print(f"\nSELECTED: v14-{passing[0][0]} (fewest tunnel REVIEW lost = {passing[0][1]}; tie-break c>a>b)")
    else:
        print("\nNO candidate passes -- stop; v3+v6 stays final.")

    # persist the summary tables (counts only)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    d1df = pd.DataFrame([{"detector": ("v13" if r == "v13" else f"v14-{r}"),
                          **{dv: d1[r].get(dv, "") for dv in CTU_DEVICES}} for r in ("v13", *RULES)])
    d1df.to_csv(OUT_DIR / "v14_dev_review.csv", index=False)
    d2rows = []
    for r in ("v13", *RULES):
        for dv in CTU_DEVICES:
            if dv in d2[r]:
                mal, n, rate = d2[r][dv]
                d2rows.append({"detector": ("v13" if r == "v13" else f"v14-{r}"), "device": dv,
                               "malicious": mal, "benign_units": n, "fp_rate": round(rate, 5),
                               "held_out_only": dv in FITTED})
    pd.DataFrame(d2rows).to_csv(OUT_DIR / "v14_dev_fp.csv", index=False)
    pd.DataFrame([{"candidate": f"v14-{r}", "malicious_lost_vs_v13": lost_mal[r],
                   "tunnel_review_to_benign": len(tun_rev_to_ben[r])} for r in RULES]).to_csv(
        OUT_DIR / "v14_dev_tunnel_cost.csv", index=False)
    print("\nwrote v14_dev_review.csv, v14_dev_fp.csv, v14_dev_tunnel_cost.csv")


if __name__ == "__main__":
    main()
