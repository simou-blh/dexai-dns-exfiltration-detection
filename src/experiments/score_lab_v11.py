"""Blind test 1 of v11: the CLOSED Docker lab, scored ONCE with the frozen v11 (docs/blind_test_protocol_v11.md).

Detection is per infected tunnel run, each judged alone and leave-one-tool-out: an EVEN run of tool T is
scored with the v11 model that never saw T (src/v11/final.py). The held-out half is the even runs; the odd
runs trained the layer and are not scored here. False positives are the lab benign client and its wildcard
probe (section 1 calls this weak evidence, because the traffic is generated). v3+v6 is scored on the same
units for comparison. Only counts are written: results/tables/lab_v11_detection.csv and lab_v11_fp.csv.
No query name, no address.

    python -I scripts/run_isolated.py src.experiments.score_lab_v11
"""
import numpy as np
import pandas as pd

from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.data.inspect_quality import OUT_DIR
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v8 import core
from src.v11.final import FinalV11

FP_PATH, DET_PATH = OUT_DIR / "lab_v11_fp.csv", OUT_DIR / "lab_v11_detection.csv"
MIN_Q = 5
COLS = ("v3+v6", "qtype layer", "v11")


def main():
    if FP_PATH.exists() or DET_PATH.exists():
        raise SystemExit("the v11 lab blind test has already been scored; it is scored once")
    fv, det = FinalV11(), detectors()
    print("v11 reproduced exactly (reference checked); v3 and v6 frozen", flush=True)
    d = load_log(lab_dir() / "collector.csv")
    man = load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"]

    # detection: one row per EVEN (held-out) tunnel run, judged alone, leave-one-tool-out
    out = []
    for r in man.itertuples():
        if r.run % 2 != 0:
            continue
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)][["ts", "src_id", "name", "qtype"]].rename(columns={"src_id": "src"})
        if len(ev) < MIN_Q:
            out.append({"run": r.run, "tool": r.tool, "mode": r.mode, "queries": len(ev), "status": "no traffic", **{m: "" for m in COLS}})
            continue
        ev = ev.reset_index(drop=True)
        t0 = float(ev["ts"].min())
        base = np.unique(((ev["ts"] - t0) // HOUR).astype(int))      # judged alone: its own hour is the baseline
        _, L, _, _ = fv.levels(ev, t0, det, which=r.tool, baseline=base)
        dec = fv.decide(L)
        row = {"run": r.run, "tool": r.tool, "mode": r.mode, "queries": len(ev), "status": "ok"}
        for m in COLS:
            row[m] = int((dec[m] == core.MALICIOUS).any())
        row["v3+v6_or_review"] = int(((dec["v3+v6"] == core.MALICIOUS) | (dec["v3+v6"] == core.REVIEW)).any())
        row["v11_or_review"] = int(((dec["v11"] == core.MALICIOUS) | (dec["v11"] == core.REVIEW)).any())
        out.append(row)
    t = pd.DataFrame(out)
    t.to_csv(DET_PATH, index=False)
    print("\n== blind test 1: held-out even runs, leave-one-tool-out ==")
    print(t.to_string(index=False))
    ok = t[t["status"] == "ok"]
    if len(ok):
        share = ok.groupby("tool")[["v3+v6", "v3+v6_or_review", "v11", "v11_or_review"]].mean().round(3)
        print("\nper-tool share of held-out runs (MALICIOUS; MALICIOUS-or-REVIEW):\n", share.to_string())

    # false positives: the benign client only (normal lookups + wildcard probe)
    ben = d[d["role"] == "benign"][["ts", "src_id", "name", "qtype"]].rename(columns={"src_id": "src"}).reset_index(drop=True)
    t0 = float(ben["ts"].min())
    base = baseline_hours(np.unique(((ben["ts"] - t0) // HOUR).astype(int)))
    u, L, _, _ = fv.levels(ben, t0, det, which="main", baseline=base)
    dec = fv.decide(L)
    scored = ~u["hour"].isin(base).to_numpy()
    probe = u["name"].str.contains("probe", na=False).to_numpy()
    rows = []
    for m in ("v3+v6", "v11"):
        v = dec[m]
        rows.append({"method": m, "units": int(scored.sum()), "malicious": int((v[scored] == core.MALICIOUS).sum()),
                     "review": int((v[scored] == core.REVIEW).sum()), "wildcard_units": int((scored & probe).sum()),
                     "wildcard_malicious": int((v[scored & probe] == core.MALICIOUS).sum())})
    fp = pd.DataFrame(rows)
    fp.to_csv(FP_PATH, index=False)
    print("\n== false positives on the generated lab benign (weak evidence, protocol section 1) ==")
    print(fp.to_string(index=False))


if __name__ == "__main__":
    main()
