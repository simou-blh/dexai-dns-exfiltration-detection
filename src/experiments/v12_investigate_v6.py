"""Part 2 investigation (diagnosis only, no model): does label novelty separate the 103 benign Google-type
v6 false alarms from tunnels, or does a name set that STOPS GROWING OVER DAYS separate them better?

v6 already rewards rarely-repeated names (its rare_r / info statistics), so the question is whether a
within-window novelty measure can tell CDN/update traffic apart from a slow or dictionary-word tunnel.
The alternative is cross-time saturation: a benign client draws names from a bounded pool that recurs
day to day, while a tunnel mints a brand-new name for almost every query and never saturates.

Development data only: CTU Windows7AD (the benign Google domains that caused the 103 alerts, 7 days) for
the benign side, and the closed lab test-1 tunnels (collector log) for the tunnel side. Names are shown
(CTU is CC BY 4.0 public and now development data; lab is synthetic).

    python -I scripts/run_isolated.py src.experiments.v12_investigate_v6
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.build_lab_events import lab_dir, load_log, load_manifest
from src.v4.longwin import registered_domain

pd.set_option("display.width", 170)
pd.set_option("display.max_rows", 60)
GOOGLE = ["gvt2.com", "googlesyndication.com", "googlevideo.com"]


def label0(name):
    """The left-most label of a query name (the part that carries data in a tunnel)."""
    n = str(name).strip(".")
    return n.split(".", 1)[0] if "." in n else n


def uniqueness(names):
    names = np.asarray(names, dtype=object)
    return len(set(names)) / max(len(names), 1)


def new_name_fraction(names, bucket):
    """For each ordered bucket (day or slice), the share of that bucket's names never seen in an earlier bucket.

    A bounded benign pool -> this falls toward 0 after the first bucket; a tunnel stays near 1.0.
    """
    df = pd.DataFrame({"name": np.asarray(names, dtype=object), "b": np.asarray(bucket)})
    seen, out = set(), []
    for b, g in df.groupby("b", sort=True):
        ns = set(g["name"])
        new = ns - seen
        out.append((b, len(g), len(ns), len(new) / max(len(ns), 1)))
        seen |= ns
    return pd.DataFrame(out, columns=["bucket", "queries", "distinct", "new_name_frac"])


def ctu_benign():
    d = pd.read_parquet(ctu_dir() / "dns_Windows7AD.parquet")
    d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
    d["reg"] = [registered_domain(n)[1] for n in d["name"]]
    d = d[d["label"] == "Benign"]
    print("================ CTU Windows7AD benign: the domains that drove the 137 v6 alerts ================")
    rows = []
    for dom in GOOGLE:
        g = d[d["reg"] == dom]
        if not len(g):
            continue
        nn = new_name_fraction(g["name"], g["day"])
        rows.append({"registered_domain": dom, "queries": len(g), "distinct_names": g["name"].nunique(),
                     "uniqueness": round(uniqueness(g["name"]), 3), "days": g["day"].nunique(),
                     "new_frac_day1": round(float(nn["new_name_frac"].iloc[0]), 3),
                     "new_frac_mean_day2+": round(float(nn["new_name_frac"].iloc[1:].mean()) if len(nn) > 1 else np.nan, 3)})
    print(pd.DataFrame(rows).to_string(index=False))
    print("\nper-day new-name fraction, googlevideo.com (the hardest: many unique CDN hostnames):")
    gv = d[d["reg"] == "googlevideo.com"]
    print(new_name_fraction(gv["name"], gv["day"]).to_string(index=False))
    return d


def lab_tunnels():
    log = load_log(lab_dir() / "collector.csv")
    man = load_manifest(lab_dir() / "manifest.jsonl")
    inf = log[log["role"] == "infected"]
    print("\n================ closed lab test-1 tunnels (infected client) ================")
    rows = []
    for tool, gm in man.groupby("tool"):
        ev = pd.concat([inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)] for r in gm.itertuples()])
        if len(ev) < 5:
            rows.append({"tool": tool, "queries": len(ev), "distinct_names": ev["name"].nunique(),
                         "uniqueness": np.nan, "label0_uniqueness": np.nan, "new_frac_mean_slice2+": np.nan})
            continue
        lab0 = [label0(n) for n in ev["name"]]
        slc = np.floor((ev["ts"].to_numpy(float) - ev["ts"].min()) / 600).astype(int)   # 10-min slices
        nn = new_name_fraction(ev["name"], slc)
        rows.append({"tool": tool, "queries": len(ev), "distinct_names": ev["name"].nunique(),
                     "uniqueness": round(uniqueness(ev["name"]), 3), "label0_uniqueness": round(uniqueness(lab0), 3),
                     "new_frac_mean_slice2+": round(float(nn["new_name_frac"].iloc[1:].mean()) if len(nn) > 1 else np.nan, 3)})
    print(pd.DataFrame(rows).to_string(index=False))
    print("\n(uniqueness = distinct names / queries; label0 = left-most label, the data-carrying part)")


def main():
    ctu_benign()
    lab_tunnels()
    print("\nReading: if Google uniqueness is high, within-window novelty cannot separate it from a tunnel; "
          "if its day-2+ new-name fraction is low while tunnels stay high, cross-time saturation can.")


if __name__ == "__main__":
    main()
