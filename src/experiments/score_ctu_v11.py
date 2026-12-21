"""Blind test 2 of v11: real benign traffic, CTU-SME-11 (docs/blind_test_protocol_v11_test2.md). Scored ONCE.

Two devices (Windows7AD, iPhone-Xs), each scored alone with the FROZEN v11 (main model) and v3 + v6 on the
same units. v11 is not retrained and no threshold is changed. Units are (device source, registered domain,
hour); v6's baseline is the first day of the device (DAY = 24 h), later units are the scored set. A scored
unit counts toward the false-alarm rate ONLY if every DNS query in it is labelled Benign; a unit with any
Malicious query is malicious/mixed (a hit there is not a false alarm) and one with any Unknown query and no
Malicious is unlabelled. Mixed and unlabelled units are excluded from the denominator and reported apart.
For every benign unit a detector alerts on, the layer (v3, v6 or query type) that fired is recorded.

Only counts are written: results/tables/ctu_v11_fp.csv, ctu_v11_layers.csv, ctu_v11_units.csv. No name, no address.

    python -I scripts/run_isolated.py src.experiments.score_ctu_v11
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.inspect_quality import OUT_DIR
from src.live.engine import detectors
from src.v4.longwin import HOUR, registered_domain
from src.v5.core import baseline_hours
from src.v8 import core
from src.v11.final import FinalV11

DEVICES = ["Windows7AD", "iPhone-Xs"]
FP_PATH, LAYER_PATH, UNIT_PATH = OUT_DIR / "ctu_v11_fp.csv", OUT_DIR / "ctu_v11_layers.csv", OUT_DIR / "ctu_v11_units.csv"


def unit_labels(ev, t0):
    """Category of every (src, registered domain, hour) unit from the labels of its queries."""
    src = pd.factorize(ev["src"])[0]
    dom = np.array([registered_domain(n)[1] for n in ev["name"]], dtype=object)
    hour = np.floor((ev["ts"].to_numpy(float) - t0) / HOUR).astype(int)
    g = pd.DataFrame({"src": src, "name": dom, "hour": hour, "lab": ev["label"].to_numpy()})
    agg = g.groupby(["src", "name", "hour"])["lab"].agg(
        mal=lambda s: (s == "Malicious").any(), unk=lambda s: (s != "Benign").any()).reset_index()
    agg["cat"] = np.where(agg["mal"], "mixed", np.where(agg["unk"], "unlabelled", "benign"))
    return agg[["src", "name", "hour", "cat"]]


def main():
    if FP_PATH.exists():
        raise SystemExit("CTU-SME-11 has already been scored; it is scored once")
    fv, det = FinalV11(), detectors()
    print("v11 reproduced (reference checked); v3 and v6 frozen", flush=True)
    fp, layers, units = [], [], []
    for device in DEVICES:
        d = pd.read_parquet(ctu_dir() / f"dns_{device}.parquet")
        d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
        ev = d[["ts", "src", "name", "qtype", "label"]].sort_values("ts", kind="stable").reset_index(drop=True)
        t0 = float(ev["ts"].min())
        base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
        u, L, _, _ = fv.levels(ev[["ts", "src", "name", "qtype"]], t0, det, which="main", baseline=base)
        dec = fv.decide(L)
        cat = unit_labels(ev, t0)
        u = u.merge(cat, on=["src", "name", "hour"], how="left")
        scored = ~u["hour"].isin(base).to_numpy()
        benign = scored & (u["cat"] == "benign").to_numpy()
        units.append({"device": device, "total_units": len(u), "scored_units": int(scored.sum()),
                      "scored_benign": int(benign.sum()), "scored_mixed": int((scored & (u["cat"] == "mixed").to_numpy()).sum()),
                      "scored_unlabelled": int((scored & (u["cat"] == "unlabelled").to_numpy()).sum())})
        for m in ("v3+v6", "v11"):
            v = dec[m]
            fp.append({"device": device, "method": m, "benign_units": int(benign.sum()),
                       "malicious": int((v[benign] == core.MALICIOUS).sum()), "review": int((v[benign] == core.REVIEW).sum()),
                       "malicious_rate": round(float((v[benign] == core.MALICIOUS).mean()) if benign.any() else 0.0, 5)})
        for name, col in (("v3", 0), ("v6", 1), ("qtype", 2)):
            layers.append({"device": device, "layer": name, "benign_units_alerted": int((L[benign, col] == core.ALERT).sum())})
        print(f"{device}: units={len(u)} scored={int(scored.sum())} benign={int(benign.sum())} "
              f"v3+v6_FP={fp[-2]['malicious']} v11_FP={fp[-1]['malicious']}", flush=True)
    pd.DataFrame(units).to_csv(UNIT_PATH, index=False)
    pd.DataFrame(fp).to_csv(FP_PATH, index=False)
    pd.DataFrame(layers).to_csv(LAYER_PATH, index=False)
    print("\n== units ==\n", pd.DataFrame(units).to_string(index=False))
    print("\n== false alarms per detector per device ==\n", pd.DataFrame(fp).to_string(index=False))
    print("\n== benign units alerted, per layer ==\n", pd.DataFrame(layers).to_string(index=False))


if __name__ == "__main__":
    main()
