"""v13 conditional-adoption scoring on the two NEW CTU-SME-11 benign devices (scored ONCE).

Protocol: docs/blind_test_protocol_v13_extension.md (+ 2026-12-22 amendment). v13 is FROZEN (section 1);
no retraining, no threshold change. For each device the FROZEN v3+v6 (via FinalV11's unmodified columns)
and v13 are scored on the same units. Reports, per detector:
  - false alarms over ALL judgeable benign units (rule 1), AND over IN-SCOPE benign units only (amendment
    A8), each with its unit count;
  - max REVIEW per source per day (rule 2; amendment A6 definition);
  - the layer (v3, v6, query-type) behind the benign alarms;
  - excluded units (mixed / unlabelled), same labelling rule as test 2.
Rules: 1) MALICIOUS FP < 1% of judgeable benign units; 2) REVIEW < 5 per source per day. met/missed per
device. Only counts/rates are written; no name, domain or address. Scored once (guarded).

    python -I scripts/run_isolated.py src.experiments.score_v13_ctu_adopt
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.inspect_quality import OUT_DIR
from src.experiments.score_ctu_v11 import unit_labels
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v8 import core
from src.v11.final import FinalV11
from src.v13 import core as v13core
from src.v13.final import FinalV13

DEVICES = ["Windows7full-2", "Nokia-TA1043-1"]
DAYSEC = 24 * HOUR
FP_PATH = OUT_DIR / "v13_adopt_fp.csv"
UNIT_PATH = OUT_DIR / "v13_adopt_units.csv"
LAYER_PATH = OUT_DIR / "v13_adopt_layers.csv"


def max_review_per_src_day(u, dec, mask, t0):
    rv = mask & (dec == core.REVIEW)
    if not rv.any():
        return 0
    day = ((u["hour"].to_numpy() * HOUR + t0) // DAYSEC).astype(int)
    return int(pd.DataFrame({"s": u["src"].to_numpy()[rv], "d": day[rv]}).groupby(["s", "d"]).size().max())


def main():
    if FP_PATH.exists():
        raise SystemExit("the new CTU devices have already been scored; they are scored once")
    fv11, fv13, det = FinalV11(), FinalV13(), detectors()
    print(f"v13 floor={fv13.floor}; v11/v3/v6 frozen; scoring {DEVICES} once", flush=True)
    fp, units, layers = [], [], []
    for device in DEVICES:
        d = pd.read_parquet(ctu_dir() / f"dns_{device}.parquet")
        d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
        ev = d[["ts", "src", "name", "qtype", "label"]].sort_values("ts", kind="stable").reset_index(drop=True)
        t0 = float(ev["ts"].min())
        evq = ev[["ts", "src", "name", "qtype"]]
        base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
        u, L11, _, _ = fv11.levels(evq, t0, det, which="main", baseline=base)      # frozen v3+v6 in cols 0,1
        _, L13, _, _ = fv13.levels(evq, t0, det, which="main", baseline=base)      # v13 (scope+floor applied)
        u = u.merge(unit_labels(ev, t0), on=["src", "name", "hour"], how="left")
        sc = v13core.unit_scope(evq, float(evq["ts"].min()))
        insc = u.merge(sc, on=["src", "name", "hour"], how="left")["in_scope"].fillna(True).to_numpy().astype(bool)
        scored = ~u["hour"].isin(base).to_numpy()
        benign = scored & (u["cat"] == "benign").to_numpy()
        binsc = benign & insc
        units.append({"device": device, "total_units": len(u), "scored_units": int(scored.sum()),
                      "scored_benign": int(benign.sum()),
                      "scored_benign_in_scope": int(binsc.sum()),
                      "scored_mixed": int((scored & (u["cat"] == "mixed").to_numpy()).sum()),
                      "scored_unlabelled": int((scored & (u["cat"] == "unlabelled").to_numpy()).sum())})
        dec11, dec13 = fv11.decide(L11), fv13.decide(L13)
        for method, dec, L in [("v3+v6", dec11["v3+v6"], L11), ("v13", dec13["v13"], L13)]:
            mrpsd = max_review_per_src_day(u, dec, benign, t0)
            for scope_tag, mask in [("all_benign", benign), ("in_scope_only", binsc)]:
                n = int(mask.sum())
                mal = int((dec[mask] == core.MALICIOUS).sum())
                fp.append({"device": device, "method": method, "scope": scope_tag, "benign_units": n,
                           "malicious": mal, "review": int((dec[mask] == core.REVIEW).sum()),
                           "malicious_rate": round(mal / n, 5) if n else 0.0,
                           "max_review_per_src_day": mrpsd if scope_tag == "all_benign" else "",
                           "rule1_FP_lt_1pct": (mal / n < 0.01) if (n and scope_tag == "all_benign") else "",
                           "rule2_REVIEW_lt_5": (mrpsd < 5) if scope_tag == "all_benign" else ""})
            cols = (("v3", 0), ("v6", 1)) if method == "v3+v6" else (("v3", 0), ("v6", 1), ("qtype", 2))
            for lname, c in cols:
                layers.append({"device": device, "method": method, "layer": lname,
                               "benign_units_alerted": int((L[benign, c] == core.ALERT).sum())})
        print(f"{device}: scored={int(scored.sum())} benign={int(benign.sum())} in_scope={int(binsc.sum())}", flush=True)
    pd.DataFrame(units).to_csv(UNIT_PATH, index=False)
    pd.DataFrame(fp).to_csv(FP_PATH, index=False)
    pd.DataFrame(layers).to_csv(LAYER_PATH, index=False)
    print("\n== units ==\n", pd.DataFrame(units).to_string(index=False), flush=True)
    print("\n== false alarms (all benign vs in-scope only), v3+v6 beside v13 ==\n", pd.DataFrame(fp).to_string(index=False), flush=True)
    print("\n== benign units alerted, per layer ==\n", pd.DataFrame(layers).to_string(index=False), flush=True)


if __name__ == "__main__":
    main()
