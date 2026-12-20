"""Shortcut and leak checks of the number of bursts in 24 hours per unit (docs/v9_plan.md, section 4). Rules and limits are those of v7.

Every candidate on its own, with every tool known to the name models of the benign units, the tunnels without their own tool.
Writes results/tables/v9_checks.csv.   Run:  python -m src.v9.checks
"""
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.v6.select import NETS
from src.v7.bench import v3_fold
from src.v7.checks import verdict
from src.v7.folds import NONE, fold_name
from src.v8.checks import CHECKS as V8_CHECKS
from src.v9 import core
from src.v9.bench import Bench9

CHECKS = OUT_DIR / "v9_checks.csv"


def main():
    old = pd.read_csv(V8_CHECKS)
    good = {(r.cutoff, r.length, bool(r.new)) for r in old[old["result"] == "passes"].itertuples()}
    bench, rows = Bench9("dev"), []
    kind = bench.tunnels.set
    k = np.isin(kind, ["recorded", "tool bursts"])
    for i, c in enumerate(core.CONFIGS):
        ben, tun = [], {}
        for n in NETS:
            net, b = v3_fold(n, ""), bench.benign[n].units
            own = b["src"].map(bench.own(n, fold_name(net, NONE), c)).fillna(-1).to_numpy(float)
            ben.append(b[["net", "site", "mean_length"]].assign(net=n, site=b["site"], bursts=bench.bursts(n, fold_name(net, NONE), c, own).astype(float)))
            tun[n] = pd.DataFrame({"bursts": bench.bursts("tunnels", net, c, -1.0)[k].astype(float), "set": kind[k]})
        v = verdict("bursts", "24 h", pd.concat(ben, ignore_index=True), tun)
        if core.variant(c) not in good:                          # a variant that failed in v8 stays out
            v["result"] = "count failed in v8"
        rows.append({"config": i, "label": core.label(c), **v})
    x = pd.DataFrame(rows).round(3)
    x.to_csv(CHECKS, index=False)
    print(x.groupby("result").size().to_string())
    print(x[["rho_worst", "place_worst", *[c for c in x if c.startswith("auc_")]]].describe().loc[["min", "max"]].T.to_string())


def passed():
    x = pd.read_csv(CHECKS)
    return set(x.loc[x["result"] == "passes", "config"])


if __name__ == "__main__":
    main()
