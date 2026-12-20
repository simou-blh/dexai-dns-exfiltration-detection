"""Shortcut and leak checks of every new feature of v7 (docs/v7_plan.md, section 2). Nothing is fitted or chosen.

shortcut: |Spearman rho| with the mean length of the subdomain part, benign windows, worst site. Out at 0.7.
place: AUC between the benign windows of two networks, worst pair. Out at 0.9.
direction: AUC of the recorded tunnels, and apart from them of those with SYNTHETIC timing, against the benign
windows of every network. Out when one lies above 0.5 and another below, or when a network lacks the feature.
Writes results/tables/v7_checks.csv.   Run:  python -m src.v7.checks
"""
from itertools import combinations

import numpy as np
import pandas as pd
from scipy.stats import rankdata, spearmanr

from src.data.inspect_quality import OUT_DIR
from src.robust.features import SHORTCUT_RHO
from src.v6.select import NETS
from src.v7 import core
from src.v7.bench import N_BENIGN, TRAIN_SETS, v3_fold
from src.v7.folds import NONE, folder, folds_tool, nets_without
from src.v7.score import key_name, read

PLACE, CAP = 0.9, 50
RECORDS = ["share_txt", "share_null", "share_cname", "share_mx_srv", "share_other", "answer_bytes"]


def auc(pos, neg):
    pos, neg = pos[~np.isnan(pos)], neg[~np.isnan(neg)]
    if not len(pos) or not len(neg):
        return float("nan")
    r = rankdata(np.r_[pos, neg])
    return float((r[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def mean_length(part, win):
    p, size = read(part, "pairs"), read(part, "names")["sub"].str.len().to_numpy(float)
    total = np.bincount(p["window"], weights=p["n_names"] * size[p["sub"]], minlength=len(win))
    return total / win["n_unique"].to_numpy(float)


def windows(part, length):
    """Burst features of the windows of one folder, in every fold of the name layer (held-out network, its own tool)."""
    win = read(part, "windows")
    win["mean_length"] = mean_length(part, win)
    layers, long = read(part, "layers"), win[win["length"] == length]
    return long, layers.loc[long.index]


def table(x, layer):
    F = pd.DataFrame(core.tested_features(x, layer), columns=core.TESTED)
    return F.assign(mean_length=x["mean_length"].to_numpy())


def in_windows(length):
    """(benign rows with net and site, tunnel rows per network) for one window length."""
    ben = []
    for i in range(1, N_BENIGN + 1):
        x, layers = windows(f"benign_{i}", length)
        net = x["net"].iloc[0]
        ben.append(table(x, layers[key_name(nets_without(v3_fold(net, "")), NONE, 0)]).assign(net=net, site=x["site"].to_numpy()))
    x, layers = windows("tunnels_dev", length)
    meta = read("tunnels_dev", "meta").set_index("id")
    keep = x["id"].map(meta["set"]).isin(TRAIN_SETS).to_numpy()
    x, layers = x[keep], layers[keep]
    few = (x.groupby("id").cumcount() < CAP).to_numpy()          # a tunnel of weeks must not speak for all
    x, layers = x[few], layers[few]
    fold = x["id"].map(meta["tool"].map(folds_tool)).to_numpy(object)
    kind, tun = x["id"].map(meta["set"]).to_numpy(object), {}
    for net in NETS:
        nets, layer = nets_without(v3_fold(net, "")), np.full(len(x), np.nan)
        for t in np.unique(fold):
            k = next(key_name(nets, t, i) for i in (0, 1, 2) if key_name(nets, t, i) in layers)
            layer[fold == t] = layers[k].to_numpy(float)[fold == t]
        tun[net] = table(x, layer).assign(set=kind)
    return pd.concat(ben, ignore_index=True), tun


def in_units():
    """The 6-hour rhythm, per active hour. Slow tools are the tunnels that last that long."""
    ben = pd.read_parquet(folder().parent / "v6" / "benign.parquet", columns=["src", "name", "hour", "site", "net", "mean_length"])
    r = pd.concat([read(f"benign_{i}", "rhythm") for i in range(1, N_BENIGN + 1)], ignore_index=True)
    ben = ben.merge(r[["src", "name", "hour", "site", "gap_sd_6h"]], on=["src", "name", "hour", "site"])
    meta = read("tunnels_dev", "meta").set_index("id")
    t = read("tunnels_dev", "rhythm")
    t = t[t["id"].map(meta["set"]).isin(["recorded", "slow tools"])]
    t["set"] = t["id"].map(meta["set"])
    ben, t = (x.assign(rhythm_6h=-x["gap_sd_6h"]) for x in (ben, t))
    return ben, {n: t for n in NETS}


def verdict(feature, unit, ben, tun):
    rho = {s: abs(spearmanr(g[feature], g["mean_length"], nan_policy="omit").statistic) if g[feature].nunique() > 1 else 0.0
           for s, g in ben[ben[feature].notna()].groupby("site")}
    by = {n: g[feature].to_numpy(float) for n, g in ben.groupby("net")}
    place = {f"{a}/{b}": auc(by[a], by[b]) for a, b in combinations(sorted(by), 2)}
    place = {k: max(v, 1 - v) for k, v in place.items() if not np.isnan(v)}
    direction = {(s, n): auc(tun[n].loc[tun[n]["set"] == s, feature].to_numpy(float), by[n]) if n in by else float("nan")
                 for n in NETS for s in tun[next(iter(tun))]["set"].unique()}
    d = np.array(list(direction.values()))
    missing = sorted({n for (_, n), v in direction.items() if np.isnan(v)})
    why = [w for bad, w in ((max(rho.values()) >= SHORTCUT_RHO, "follows name length"), (max(place.values(), default=0) >= PLACE, "tells networks apart"),
                            (not (np.nanmin(d) > 0.5 or np.nanmax(d) < 0.5), "direction differs"), (bool(missing), "missing in " + ", ".join(missing))) if bad]
    return {"feature": feature, "per": unit, "rho_worst": max(rho.values()), "rho_site": max(rho, key=rho.get), "place_worst": max(place.values(), default=np.nan),
            **{f"auc_{'recorded' if s == 'recorded' else 'synthetic'}_{n}": v for (s, n), v in direction.items()}, "result": "; ".join(why) or "passes"}


def main():
    rows = []
    for length in core.LENGTHS:
        ben, tun = in_windows(length)
        rows += [verdict(f, f"{length // 60} min", ben, tun) for f in core.TESTED]
    rows.append(verdict("rhythm_6h", "6 h", *in_units()))
    if (folder() / "records.parquet").exists():
        r = pd.read_parquet(folder() / "records.parquet")
        ben, tun = r[r["tool"] == "benign"], r[r["tool"] != "benign"].groupby(["net", "capture"]).head(CAP).assign(set="recorded")
        rows += [verdict(f, "10 min", ben, {n: tun for n in ben["net"].unique()}) for f in RECORDS]
        r.assign(kind=np.where(r["tool"] == "benign", r["site"], r["tool"])).groupby("kind")[[*RECORDS, "mean_length"]].mean().round(3).to_csv(OUT_DIR / "v7_records.csv")
    x = pd.DataFrame(rows).round(3)
    x.to_csv(OUT_DIR / "v7_checks.csv", index=False)
    print(x.to_string())


if __name__ == "__main__":
    main()
