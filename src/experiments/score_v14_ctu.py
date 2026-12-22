"""v14 adoption scoring on the new benign CTU-SME-11 device Windows7full-3 (scored ONCE, whole stream).

Pre-registered: docs/blind_test_protocol_v14.md. v3+v6 and v13 are reported beside v14 for information.
Rules (whole stream, no held-out exception): 1) MALICIOUS FP < 1% of judgeable benign units;
2) REVIEW < 5 per source per day. Reports FP over all judgeable benign units AND in-scope only (with
counts), the real-DNS-only FP, max REVIEW/src-day, the layer behind each alarm, and excluded units.
Counts and rates only. Guarded: refuses if the output already exists (scored once).

    python -I scripts/run_isolated.py src.experiments.score_v14_ctu
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.inspect_quality import OUT_DIR
from src.experiments.score_ctu_v11 import unit_labels
from src.live.engine import detectors
from src.v4.longwin import HOUR, registered_domain
from src.v5.core import baseline_hours
from src.v8 import core
from src.v11.final import FinalV11
from src.v13 import core as v13core
from src.v13.final import FinalV13
from src.v14.final import FinalV14

DEVICE = "Windows7full-3"
DAYSEC = 24 * HOUR
FP_PATH = OUT_DIR / "v14_ctu_fp.csv"
UNIT_PATH = OUT_DIR / "v14_ctu_units.csv"
LAYER_PATH = OUT_DIR / "v14_ctu_layers.csv"
REAL_PATH = OUT_DIR / "v14_ctu_real_dns.csv"


def max_review_per_src_day(u, dec, mask, t0):
    rv = mask & (dec == core.REVIEW)
    if not rv.any():
        return 0
    day = ((u["hour"].to_numpy() * HOUR + t0) // DAYSEC).astype(int)
    return int(pd.DataFrame({"s": u["src"].to_numpy()[rv], "d": day[rv]}).groupby(["s", "d"]).size().max())


def qcls(name, qt):
    n = name or ""; nl = n.lower()
    if qt in ("NB", "NBSTAT") or n == "*":
        return "netbios"
    if nl.endswith(".local") or nl.endswith(".local."):
        return "mdns"
    if nl.endswith(".arpa") or nl.endswith(".arpa."):
        return "ptr_reverse"
    if "." not in n.strip(".") and n not in ("*", "-", ""):
        return "llmnr_singlelabel"
    return "real_dns"


def main():
    if FP_PATH.exists():
        raise SystemExit(f"{DEVICE} has already been scored; it is scored once")
    det = detectors()
    fv11, fv13, fv14 = FinalV11(), FinalV13(), FinalV14(rule="c")
    print(f"scoring {DEVICE} once; v14 rule={fv14.rule}; v3+v6 and v13 beside", flush=True)

    d = pd.read_parquet(ctu_dir() / f"dns_{DEVICE}.parquet")
    d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
    ev = d[["ts", "src", "name", "qtype", "label"]].sort_values("ts", kind="stable").reset_index(drop=True)
    t0 = float(ev["ts"].min())
    evq = ev[["ts", "src", "name", "qtype"]]
    base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))

    u11, L11, _, _ = fv11.levels(evq, t0, det, which="main", baseline=base)       # v3+v6 (frozen, unmodified)
    u, L13, _, _ = fv14.v13.levels(evq, t0, det, which="main", baseline=base)     # v13 cols 0,1,2 (scoped)
    sc = v13core.unit_scope(evq, t0)
    insc = u[["src", "name", "hour"]].merge(sc, on=["src", "name", "hour"], how="left")["in_scope"].fillna(True).to_numpy().astype(bool)
    ql14 = np.where(insc, fv14._qtype_column(evq.reset_index(drop=True), u, det, "main"), core.NO)
    L14 = np.column_stack([L13[:, 0], L13[:, 1], ql14])

    u = u.merge(unit_labels(ev, t0), on=["src", "name", "hour"], how="left")
    scored = ~u["hour"].isin(base).to_numpy()
    benign = scored & (u["cat"] == "benign").to_numpy()
    binsc = benign & insc
    # unit domain-kind (modal class of its queries) for the real-DNS split
    evq2 = evq.copy(); evq2["hour"] = ((evq2["ts"] - t0) // HOUR).astype(int)
    evq2["cls"] = [qcls(n, str(qt)) for n, qt in zip(evq2["name"], evq2["qtype"])]
    evq2["dom"] = [registered_domain(n)[1] for n in evq2["name"]]
    cls = evq2.groupby(["src", "dom", "hour"])["cls"].agg(lambda s: s.value_counts().index[0]).reset_index().rename(columns={"dom": "name"})
    u = u.merge(cls, on=["src", "name", "hour"], how="left")
    real = benign & (u["cls"] == "real_dns").to_numpy()

    methods = [("v3+v6", fv11.decide(L11)["v3+v6"], L11, (("v3", 0), ("v6", 1))),
               ("v13", fv13.decide(L13)["v13"], L13, (("v3", 0), ("v6", 1), ("qtype", 2))),
               ("v14", fv14.decide(L14)["v13"], L14, (("v3", 0), ("v6", 1), ("qtype", 2)))]

    fp, layers, realrows = [], [], []
    for method, dec, L, cols in methods:
        mrpsd = max_review_per_src_day(u, dec, benign, t0)
        for scope_tag, mask in [("all_benign", benign), ("in_scope_only", binsc)]:
            n = int(mask.sum()); mal = int((dec[mask] == core.MALICIOUS).sum())
            fp.append({"device": DEVICE, "method": method, "scope": scope_tag, "benign_units": n,
                       "malicious": mal, "review": int((dec[mask] == core.REVIEW).sum()),
                       "malicious_rate": round(mal / n, 5) if n else 0.0,
                       "max_review_per_src_day": mrpsd if scope_tag == "all_benign" else "",
                       "rule1_FP_lt_1pct": (mal / n < 0.01) if (n and scope_tag == "all_benign") else "",
                       "rule2_REVIEW_lt_5": (mrpsd < 5) if scope_tag == "all_benign" else ""})
        for lname, c in cols:
            layers.append({"device": DEVICE, "method": method, "layer": lname,
                           "benign_units_alert": int((L[benign, c] == core.ALERT).sum()),
                           "benign_units_weak_review": int((L[benign, c] == core.WEAK).sum())})
        nr = int(real.sum()); mr = int((dec[real] == core.MALICIOUS).sum())
        realrows.append({"device": DEVICE, "method": method, "real_dns_benign_units": nr,
                         "malicious": mr, "real_dns_fp_rate": round(mr / nr, 5) if nr else 0.0})

    units = [{"device": DEVICE, "total_units": len(u), "scored_units": int(scored.sum()),
              "scored_benign": int(benign.sum()), "scored_benign_in_scope": int(binsc.sum()),
              "scored_benign_real_dns": int(real.sum()),
              "scored_mixed": int((scored & (u["cat"] == "mixed").to_numpy()).sum()),
              "scored_unlabelled": int((scored & (u["cat"] == "unlabelled").to_numpy()).sum())}]

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(units).to_csv(UNIT_PATH, index=False)
    pd.DataFrame(fp).to_csv(FP_PATH, index=False)
    pd.DataFrame(layers).to_csv(LAYER_PATH, index=False)
    pd.DataFrame(realrows).to_csv(REAL_PATH, index=False)
    print("\n== units ==\n", pd.DataFrame(units).to_string(index=False), flush=True)
    print("\n== FP / REVIEW ==\n", pd.DataFrame(fp).to_string(index=False), flush=True)
    print("\n== layers (benign units) ==\n", pd.DataFrame(layers).to_string(index=False), flush=True)
    print("\n== real-DNS only ==\n", pd.DataFrame(realrows).to_string(index=False), flush=True)


if __name__ == "__main__":
    main()
