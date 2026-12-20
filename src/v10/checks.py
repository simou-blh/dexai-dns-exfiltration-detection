"""Shortcut and leak checks of every feature of v10, on windows with at least 8 names (docs/v10_plan.md, section 3).

Out: |Spearman rho| with the mean name length at 0.7 or more on a site; AUC between two networks at 0.9 or more
(networks with at least 30 such windows); recorded tunnels above the benign windows in no network.
Writes results/tables/v10_checks.csv.   Run:  python -m src.v10.checks
"""
from itertools import combinations

import numpy as np
import pandas as pd
from scipy.stats import spearmanr

from src.data.inspect_quality import OUT_DIR
from src.robust.features import SHORTCUT_RHO
from src.v6.select import NETS
from src.v7.bench import N_BENIGN, TRAIN_SETS, v3_fold
from src.v7.checks import PLACE, auc, mean_length
from src.v7.folds import NONE, fold_name
from src.v7.score import read
from src.v8.encoded import column
from src.v10 import core
from src.v10.bench import PER_TUNNEL, windows

CHECKS, LEAST = OUT_DIR / "v10_checks.csv", 30


def verdict(f, ben, tun):
    """ben: net, site, mean_length and the features per window; tun: network -> the same features and the set of tunnels."""
    sites = {s: g for s, g in ben.groupby("site") if len(g) >= LEAST and g[f].nunique() > 1}
    rho = {s: abs(float(spearmanr(g[f], g["mean_length"]).statistic)) for s, g in sites.items()}
    by = {n: g[f].to_numpy(float) for n, g in ben.groupby("net")}
    place = {f"{a}/{b}": auc(by[a], by[b]) for a, b in combinations([n for n in by if len(by[n]) >= LEAST], 2)}
    place = {k: max(v, 1 - v) for k, v in place.items()}
    up = {(s, n): auc(tun[n].loc[tun[n]["set"] == s, f].to_numpy(float), by[n]) for s in TRAIN_SETS for n in NETS if n in by}
    why = [w for bad, w in ((max(rho.values(), default=0) >= SHORTCUT_RHO, "follows name length"), (max(place.values(), default=0) >= PLACE, "tells networks apart"),
                            (not any(v > 0.5 for (s, _), v in up.items() if s == "recorded"), "not higher for tunnels")) if bad]
    return {"feature": f, "rho_worst": max(rho.values(), default=0), "rho_site": max(rho, key=rho.get, default="-"), "place_worst": max(place.values(), default=0),
            "place_pair": max(place, key=place.get, default="-"), **{f"auc_{'recorded' if s == 'recorded' else 'bursts'}_{n}": v for (s, n), v in up.items()}, "result": "; ".join(why) or "passes"}


def main():
    ben = []
    for i in range(1, N_BENIGN + 1):
        w, x, e = windows(f"benign_{i}")
        net, win = w["net"].iloc[0], read(f"benign_{i}", "windows")
        ben.append(x.assign(encoded=e[column(fold_name(v3_fold(net, ""), NONE), 0.5)], net=net, site=w["site"], mean_length=pd.Series(mean_length(f"benign_{i}", win), index=win.index).loc[x.index]))
    ben = pd.concat(ben, ignore_index=True)
    w, x, e = windows("tunnels_dev")
    kind = w["id"].map(read("tunnels_dev", "meta").set_index("id")["set"])
    k = kind.isin(TRAIN_SETS) & (w.groupby("id").cumcount() < PER_TUNNEL)
    tun = {n: x[k].assign(encoded=e.loc[k, column(v3_fold(n, ""), 0.5)], set=kind[k]) for n in NETS}
    t = pd.DataFrame([verdict(f, ben, tun) for f in core.FEATURES]).round(3)
    t.to_csv(CHECKS, index=False)
    print(ben.groupby("site").size().to_dict())
    print(t.T.to_string())
    print(ben.groupby("net")[core.FEATURES].median().round(2).to_string())
    print(tun["GraphTunnel"].groupby("set")[core.FEATURES].median().round(2).to_string())


def passed():
    x = pd.read_csv(CHECKS)
    return [f for f in core.FEATURES if f in set(x.loc[x["result"] == "passes", "feature"])]


if __name__ == "__main__":
    main()
