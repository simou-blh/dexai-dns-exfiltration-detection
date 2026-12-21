"""Part 3 feasibility (diagnosis, no v12 model yet): can a minimum non-plain SHARE plus an absolute non-plain
COUNT floor suppress the benign query-type REVIEW/alerts without dropping the tunnel windows the layer catches?

non-plain = any query that is not A/AAAA/PTR/HTTPS = the five v11 shares summed. A window's non-plain count
= non-plain share x queries. The floor must sit below every training tunnel window that the frozen v11 qtype
layer actually ALERTS on (those windows are the layer's detection), and above the benign trace-TXT/SRV windows.

Development data only: records.parquet (training tunnels + benign per net) and CTU benign windows.
    python -I scripts/run_isolated.py src.experiments.v12_investigate_qtype
"""
import numpy as np
import pandas as pd

from src.data.build_ctu_sme11 import ctu_dir
from src.data.inspect_quality import ROOT, load_config
from src.v4.longwin import registered_domain
from src.v11 import core as v11core
from src.v11.final import load as load_v11

pd.set_option("display.width", 170)


def ctu_windows(device):
    d = pd.read_parquet(ctu_dir() / f"dns_{device}.parquet")
    d = d[(d["name"].notna()) & (d["name"] != "") & (d["name"] != "-")].reset_index(drop=True)
    ev = d.rename(columns={"qtype": "qtype"})[["ts", "src", "name", "qtype", "label"]]
    q = v11core.qshares(ev.assign(qtype=ev["qtype"].astype(str)))
    # recompute queries per window for the absolute count (qshares drops it)
    t0 = float(ev["ts"].min())
    src = pd.factorize(ev["src"])[0]
    dom = np.array([registered_domain(n)[1] for n in ev["name"]], dtype=object)
    w10 = np.floor((ev["ts"].to_numpy(float) - t0) / v11core.LENGTH).astype(int)
    plain = ev["qtype"].astype(str).str.upper().isin(v11core.PLAIN).to_numpy()
    qn = pd.DataFrame({"src": src, "dom": dom, "w10": w10, "ben": (ev["label"] == "Benign").to_numpy(), "np": ~plain}).groupby(["src", "dom", "w10"]).agg(
        queries=("src", "size"), benign=("ben", "all"), nonplain_count=("np", "sum")).reset_index()
    m = q.merge(qn, on=["src", "dom", "w10"])
    m["nonplain_share"] = m["nonplain_count"] / m["queries"]
    return m


def main():
    models = load_v11()
    main_model, alert = models["main"]["model"], models["main"]["alert"]
    rec = pd.read_parquet(ROOT / load_config()["paths"]["processed_dir"] / "v7" / "records.parquet")
    rec = rec[rec[v11core.SHARES].notna().all(axis=1)].copy()
    rec["nonplain_share"] = rec["share_other"]              # records: share_other already = all non-plain
    rec["nonplain_count"] = (rec["nonplain_share"] * rec["queries"]).round().astype(int)
    tun = rec[rec["tool"] != "benign"].copy()
    tun["score"] = main_model.score(tun[v11core.SHARES].to_numpy(float))
    hit = tun[tun["score"] >= alert]                       # windows the v11 qtype layer actually alerts on
    print(f"training tunnel windows: {len(tun)}, of which qtype-layer ALERT: {len(hit)}")
    print("\nnon-plain SHARE of the alerting tunnel windows (quantiles):")
    print(hit["nonplain_share"].quantile([0, .01, .05, .1, .25, .5]).round(3).to_string())
    print("non-plain COUNT of the alerting tunnel windows (quantiles):")
    print(hit["nonplain_count"].quantile([0, .01, .05, .1, .25, .5]).round(1).to_string())

    S_min = float(hit["nonplain_share"].min())
    C_min = int(hit["nonplain_count"].min())
    print(f"\ncandidate floors from alerting tunnel windows: S_min={S_min:.3f}, C_min={C_min}")

    print("\nbenign windows still ELIGIBLE under AND-gate (share>=S_min AND count>=C_min), by source:")
    for name, b in [("records-dev benign", rec[rec["tool"] == "benign"]),
                    ("CTU Windows7AD benign", ctu_windows("Windows7AD").query("benign")),
                    ("CTU iPhone-Xs benign", ctu_windows("iPhone-Xs").query("benign"))]:
        elig = (b["nonplain_share"] >= S_min) & (b["nonplain_count"] >= C_min)
        print(f"  {name}: {len(b)} benign windows, {int(elig.sum())} still eligible "
              f"({100*elig.mean():.2f}%) vs {int((b['nonplain_share']>0).sum())} with any non-plain query")


if __name__ == "__main__":
    main()
