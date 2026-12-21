"""Diagnosis of the v11 blind-test-2 false alarms on CTU-SME-11 (now development data, no longer blind).

No model is built and no frozen file changes: this re-runs the SAME frozen scoring as
src.experiments.score_ctu_v11 and only describes which benign units alerted, by registered domain,
source and query type. CTU-SME-11 is CC BY 4.0 public data and is now development data, so names are shown.

    python -I scripts/run_isolated.py src.experiments.diagnose_ctu_fp
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.live.engine import detectors
from src.v4.longwin import HOUR, registered_domain
from src.v5.core import baseline_hours
from src.v7 import core as lv
from src.v8 import core
from src.v11.final import FinalV11

pd.set_option("display.max_rows", 200)
pd.set_option("display.width", 160)
DEVICES = ["Windows7AD", "iPhone-Xs"]


def kind(name: str) -> str:
    n = str(name).lower().rstrip(".")
    if n.endswith("in-addr.arpa") or n.endswith("ip6.arpa"):
        return "reverse (PTR)"
    if "." not in n:
        return "single-label/NetBIOS"
    if n.endswith((".local", ".localdomain", ".home", ".lan", ".internal", ".corp")):
        return "internal suffix"
    if n.split(".")[0] in ("wpad", "isatap"):
        return "internal service"
    return "external"


def main():
    fv, det = FinalV11(), detectors()
    print("v11 reproduced (reference checked); v3 and v6 frozen\n", flush=True)
    for device in DEVICES:
        d = pd.read_parquet(ctu_dir() / f"dns_{device}.parquet")
        d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
        ev = d[["ts", "src", "name", "qtype", "label"]].sort_values("ts", kind="stable").reset_index(drop=True)
        t0 = float(ev["ts"].min())
        base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
        u, L, _, _ = fv.levels(ev[["ts", "src", "name", "qtype"]], t0, det, which="main", baseline=base)
        dec = fv.decide(L)

        # per-row keys identical to the scorer's factorize/registered_domain/hour
        row = pd.DataFrame({
            "src": pd.factorize(ev["src"])[0],
            "name": [registered_domain(n)[1] for n in ev["name"]],
            "hour": np.floor((ev["ts"].to_numpy(float) - t0) / HOUR).astype(int),
            "qtype": ev["qtype"].astype(str).to_numpy(),
            "label": ev["label"].to_numpy(),
        })
        row["kind"] = row["name"].map(kind)
        lab = row.groupby(["src", "name", "hour"])["label"].agg(
            mal=lambda s: (s == "Malicious").any(), unk=lambda s: (s != "Benign").any()).reset_index()
        lab["cat"] = np.where(lab["mal"], "mixed", np.where(lab["unk"], "unlabelled", "benign"))
        u = u.merge(lab[["src", "name", "hour", "cat"]], on=["src", "name", "hour"], how="left")
        scored = ~u["hour"].isin(base).to_numpy()
        benign = scored & (u["cat"] == "benign").to_numpy()

        v6a = benign & (L[:, 1] == lv.ALERT)
        qta = benign & (L[:, 2] == lv.ALERT)
        print(f"================= {device} =================")
        print(f"scored benign units = {int(benign.sum())};  v6 ALERT = {int(v6a.sum())};  qtype ALERT = {int(qta.sum())}")

        for tag, mask in (("v6 ALERT (false alarm)", v6a), ("qtype ALERT (false alarm)", qta)):
            if not mask.any():
                print(f"\n-- {tag}: none --")
                continue
            au = u.loc[mask, ["src", "name", "hour"]].copy()
            print(f"\n-- {tag}: {len(au)} units, "
                  f"{au['name'].nunique()} distinct registered domains, {au['src'].nunique()} distinct sources --")
            m = row.merge(au, on=["src", "name", "hour"], how="inner")
            by_kind = au.merge(row[["src", "name", "hour", "kind"]].drop_duplicates(), on=["src", "name", "hour"])
            print("  units by domain kind:")
            print(by_kind["kind"].value_counts().to_string())
            g = au.groupby("name").size().sort_values(ascending=False)
            print("  top registered domains (units):")
            print(g.head(15).to_string())
            print("  query types in those units (rows):")
            print(m["qtype"].value_counts().head(12).to_string())

        # REVIEW breakdown
        rb = benign & (dec["v3+v6"] == core.REVIEW)
        rv = benign & (dec["v11"] == core.REVIEW)
        print(f"\n-- REVIEW on benign: v3+v6 = {int(rb.sum())}, v11 = {int(rv.sum())} --")
        extra = rv & ~rb & (dec["v3+v6"] == core.BENIGN)
        q_weak = benign & (dec["v11"] == core.REVIEW) & (L[:, 2] == lv.WEAK)
        v6_weak = benign & (dec["v11"] == core.REVIEW) & (L[:, 1] == lv.WEAK)
        print(f"   v11 REVIEW units whose qtype layer is WEAK: {int(q_weak.sum())}")
        print(f"   v11 REVIEW units whose v6 layer is WEAK:    {int(v6_weak.sum())}")
        ud = u.loc[rv, ["src", "hour"]].copy()
        ud["day"] = pd.to_datetime(ud["hour"].to_numpy() * HOUR + t0, unit="s").date
        if len(ud):
            print("   v11 REVIEW per source per day (units):")
            print(ud.groupby(["src", "day"]).size().sort_values(ascending=False).head(25).to_string())
        print()


if __name__ == "__main__":
    main()
