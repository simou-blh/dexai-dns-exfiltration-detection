"""Why v3 + v6 miss dns2tcp, ozymandns and dnsshell (docs/v10_error_analysis.md). Development data; nothing is fitted or chosen.

A tunnel is missed when neither v3 (without the network and the tool) nor v6 calls it MALICIOUS. Writes
results/tables/v10_errors_tunnels.csv (shares and reasons per tool, set and held-out network) and v10_errors_names.csv
(20 names per tool, drawn at random over the captures missed with CIC held out, with the name score of v3 and the
features that pushed it down, SHAP). Subdomain parts only, from the public tunnel recordings.

Run from the project root:  python -m src.v10.errors
"""
import json

import numpy as np
import pandas as pd

from src.data import build_v6_tables as v6t
from src.data.inspect_quality import OUT_DIR
from src.explainability.shap_analysis import shap_values_positive
from src.v3.pipeline import NAME_CONFIGS, SEEDS
from src.v6.core import RULES, Networks
from src.v6.select import NETS
from src.v7.errors import V6_OUTER, best_windows, reason_v3, reason_v6
from src.v7.folds import bigrams, load, nets_without, static
from src.v7.score import read

TOOLS, HELD, NAMES, SEED = ("dns2tcp", "ozymandns", "dnsshell"), "CIC", 20, 10
SETS = ("recorded", "tool bursts", "slow tools")


def explain(subs, tool):
    """Per name: mean score of the five seeds, and mean SHAP value of every feature (log-odds)."""
    st, score, total = static(subs), 0, None
    for seed in SEEDS:
        fold = load(seed)
        i, nets = fold["config"][HELD, tool][0], nets_without(HELD)
        m = fold["namers"][nets, tool, i]
        B = bigrams({(nets, 0, 0): m}, subs)[nets]
        score = score + m.score(st, B, np.array([len(s) == 0 for s in subs])) / len(SEEDS)
        X = np.hstack([st, B]).astype(np.float32)[:, m.cols]
        s = pd.DataFrame(shap_values_positive(m.model, X, NAME_CONFIGS[i]["family"]), columns=m.features) / len(SEEDS)
        total = s if total is None else total.add(s, fill_value=0)
    return score, total


def main():
    part = "tunnels_dev"
    meta = read(part, "meta")
    meta = meta[meta["tool"].isin(TOOLS)]
    win, votes, units = read(part, "windows"), read(part, "votes"), read(part, "units")
    win = win[win["id"].isin(meta["id"])]
    votes = votes.loc[votes.index.isin(win.index)]
    b = best_windows(win, votes, meta)
    grid = meta.merge(pd.DataFrame({"net": NETS}), how="cross").merge(b, on=["id", "net"], how="left").fillna({"windows": 0, "votes": 0})
    grid["v3"] = reason_v3(grid)
    data = Networks(pd.read_parquet(v6t.folder() / "benign.parquet"))
    outer = json.loads(V6_OUTER.read_text(encoding="utf-8"))["outer"]
    u = units[units["id"].isin(meta["id"])]
    six = pd.concat([reason_v6(u, data, n, RULES[outer[n]["rule"]]).assign(net=n) for n in NETS]).reset_index()
    grid = grid.merge(six, on=["id", "net"], how="left").fillna({"v6": "fewer than 5 queries"})
    grid["missed"] = (grid["v3"] != "caught") & (grid["v6"] != "caught")
    s = grid.groupby(["tool", "set", "cell", "net"]).agg(
        tunnels=("id", "size"), missed=("missed", "sum"), name_percentile=("name", "median"), volume_percentile=("volume", "median"),
        why_v3=("v3", lambda x: "; ".join(f"{k} {v}" for k, v in x[x != "caught"].value_counts().items()) or "-"),
        why_v6=("v6", lambda x: "; ".join(f"{k} {v}" for k, v in x[x != "caught"].value_counts().items()) or "-")).reset_index()
    s.round(4).to_csv(OUT_DIR / "v10_errors_tunnels.csv", index=False)
    print(s.round(3).to_string())

    pairs, names, rows, rng = read(part, "pairs"), read(part, "names")["sub"], [], np.random.default_rng(SEED)
    pairs = pairs[pairs["window"].isin(win.index)]
    owner = pairs["window"].map(win["id"])
    for tool in TOOLS:
        miss = grid[(grid["tool"] == tool) & (grid["net"] == HELD) & grid["missed"]]
        caps = {c: g["id"].tolist() for c, g in miss.groupby("capture")}
        pool = {c: rng.permutation(np.unique(pairs.loc[owner.isin(i), "sub"])) for c, i in caps.items()}
        picked, k = [], 0
        while len(picked) < NAMES and any(len(p) > k for p in pool.values()):   # one name per capture in turn
            picked += [(c, p[k]) for c, p in pool.items() if len(p) > k and p[k] not in {x for _, x in picked}]
            k += 1
        picked = picked[:NAMES]
        score, shap = explain([names[x] for _, x in picked], tool)
        for j, (c, x) in enumerate(picked):
            low, high = shap.iloc[j].nsmallest(2), shap.iloc[j].nlargest(1)
            rows.append({"tool": tool, "capture": c, "name": names[x][:80], "length": len(names[x]), "v3_name_score": score[j],
                         "pushed_down_by": "; ".join(f"{f} {v:+.1f}" for f, v in low.items() if v < 0) or "nothing", "pushed_up_by": "; ".join(f"{f} {v:+.1f}" for f, v in high.items())})
        print(tool, "captures missed:", len(caps))
    x = pd.DataFrame(rows).round(3)
    x.to_csv(OUT_DIR / "v10_errors_names.csv", index=False)
    print(x.to_string())


if __name__ == "__main__":
    main()
