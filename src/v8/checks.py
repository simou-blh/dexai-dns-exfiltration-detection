"""Shortcut and leak checks of the count of encoded names (docs/v8_plan.md, section 5). Rules and limits are those of v7.

Writes results/tables/v8_checks.csv.   Run:  python -m src.v8.checks
"""
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.v6.select import NETS
from src.v7.bench import N_BENIGN, TRAIN_SETS, v3_fold
from src.v7.checks import CAP, mean_length, verdict
from src.v7.folds import NONE, fold_name
from src.v7.score import read
from src.v8 import core
from src.v8.encoded import column

CHECKS = OUT_DIR / "v8_checks.csv"


def windows(part):
    win = read(part, "windows")
    win["mean_length"] = mean_length(part, win)
    e = read(part, "encoded")
    return win.loc[e.index], e


def main():
    ben, rows = [], []
    for i in range(1, N_BENIGN + 1):
        w, e = windows(f"benign_{i}")
        fold = fold_name(v3_fold(w["net"].iloc[0], ""), NONE)
        ben.append(w[["net", "site", "length", "n_new", "mean_length"]].assign(**{str(c): e[column(fold, c)] for c in core.CUTOFFS}))
    ben = pd.concat(ben, ignore_index=True)
    w, e = windows("tunnels_dev")
    kind = w["id"].map(read("tunnels_dev", "meta").set_index("id")["set"])
    for cutoff, length, new in core.VARIANTS:
        b = ben[ben["length"] == length]
        k = ((w["length"] == length) & kind.isin(TRAIN_SETS)).to_numpy(copy=True)
        k[k] = (w[k].groupby("id").cumcount() < CAP).to_numpy()  # a tunnel of weeks must not speak for all
        f = "encoded_new" if new else "encoded"
        b = b.assign(**{f: np.log1p(core.count(b[str(cutoff)], b["n_new"], new))})
        tun = {n: pd.DataFrame({f: np.log1p(core.count(e.loc[k, column(v3_fold(n, ""), cutoff)], w.loc[k, "n_new"], new)), "set": kind[k]}) for n in NETS}
        rows.append({"cutoff": cutoff, "length": length, "new": new, **verdict(f, f"{length // 60} min", b, tun)})
    x = pd.DataFrame(rows).round(3)
    x.to_csv(CHECKS, index=False)
    print(x.drop(columns=["length", "new"]).to_string())


def passed():
    """Variants that may enter the selection, and whether any passed. Without one all are kept (plan, section 5)."""
    x = pd.read_csv(CHECKS)
    good = {(r.cutoff, r.length, bool(r.new)) for r in x[x["result"] == "passes"].itertuples()}
    return (good, True) if good else (set(core.VARIANTS), False)


if __name__ == "__main__":
    main()
