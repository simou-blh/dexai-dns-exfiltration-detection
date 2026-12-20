"""Score the CLOSED Docker lab with the FROZEN detectors (docs/blind_test_protocol_v11.md). Run ONCE.

False positives are measured on the benign client and its wildcard probe only (section 1 calls this weak
evidence, because the traffic is generated). Detection is measured per tunnel run on the infected client,
using the manifest for the tool and the clock window, so the detector is never told which run is which.
Only counts are written: results/tables/lab_fp.csv and lab_detection.csv. No query name, no address.

v11 does not exist yet, so this scores the current FINAL detector (v3 + v6, through v10's silent layer).
When v11 is built and frozen it is added here, and this becomes blind test 1 of the v11 protocol.

    python -I scripts/run_isolated.py src.experiments.score_lab
"""
import numpy as np
import pandas as pd

from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.data.inspect_quality import OUT_DIR
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v8 import core
from src.v10.final import FinalV10

FP_PATH, DET_PATH = OUT_DIR / "lab_fp.csv", OUT_DIR / "lab_detection.csv"


def units(ev, det, ten, baseline):
    u, L, _, _ = ten.levels(ev.reset_index(drop=True), float(ev["ts"].min()), det, baseline=baseline)
    return u, ten.decide(L)


def main():
    if FP_PATH.exists() or DET_PATH.exists():
        raise SystemExit("the lab has already been scored; it is scored once")
    d = load_log(lab_dir() / "collector.csv")
    man = load_manifest(lab_dir() / "manifest.jsonl")
    det, ten = detectors(), FinalV10()
    print("detectors and the final layer reproduced exactly", flush=True)
    t0 = float(d["ts"].min())
    base = baseline_hours(np.unique(((d["ts"] - t0) // HOUR).astype(int)))

    # false positives: the benign client only (normal lookups + wildcard probe)
    ben = d[d["role"] == "benign"][["ts", "src_id", "name"]].rename(columns={"src_id": "src"})
    u, dec = units(ben, det, ten, base)
    scored = ~u["hour"].isin(base).to_numpy()
    probe = u["name"].str.contains("probe", na=False).to_numpy()
    rows = []
    for m, v in dec.items():
        rows.append({"method": m, "units": int(scored.sum()), "malicious": int((v[scored] == core.MALICIOUS).sum()),
                     "review": int((v[scored] == core.REVIEW).sum()), "wildcard_units": int((scored & probe).sum()),
                     "wildcard_malicious": int((v[scored & probe] == core.MALICIOUS).sum())})
    pd.DataFrame(rows).to_csv(FP_PATH, index=False)
    print(pd.DataFrame(rows).to_string(index=False))

    # detection: one row per tunnel run of the infected client, judged alone
    inf, out = d[d["role"] == "infected"], []
    for r in man.itertuples():
        ev = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)][["ts", "src_id", "name"]].rename(columns={"src_id": "src"})
        if len(ev) < 5:
            out.append({"run": r.run, "tool": r.tool, "mode": r.mode, "queries": len(ev), "status": "no traffic", "v3+v6": "", "v10": ""})
            continue
        _, dec = units(ev, det, ten, baseline_hours(np.unique(((ev["ts"] - ev["ts"].min()) // HOUR).astype(int))))
        out.append({"run": r.run, "tool": r.tool, "mode": r.mode, "queries": len(ev), "status": "ok",
                    **{m: int((dec[m] == core.MALICIOUS).any()) for m in ("v3+v6", "v10")}})
    t = pd.DataFrame(out)
    t.to_csv(DET_PATH, index=False)
    ok = t[t["status"] == "ok"]
    print(t.to_string(index=False))
    if len(ok):
        by_tool = ok.groupby("tool")[["v3+v6", "v10"]].mean()
        print("\nper-tool share of runs MALICIOUS:\n", by_tool.round(2).to_string())
        print("mean over tools:", by_tool.mean().round(3).to_dict())


if __name__ == "__main__":
    main()
