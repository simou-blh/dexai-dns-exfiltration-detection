"""Why v3 and v6 miss tunnels (docs/v7_error_analysis.md). Development data; nothing is fitted or chosen.

Writes results/tables/v7_errors_tunnels.csv (one row per development tunnel and held-out network:
what each detector saw and why it missed), v7_errors_summary.csv and v7_errors_shap.csv (what
pushed the name score of the missed tunnels down, against the tunnels that were caught).

Run from the project root:  python -m src.v7.errors
"""
import numpy as np
import pandas as pd

from src.data import build_v6_tables as v6t
from src.data.inspect_quality import OUT_DIR
from src.explainability.shap_analysis import shap_values_positive
from src.v3.pipeline import NAME_CONFIGS, SEEDS
from src.v6.core import RULES, Networks
from src.v6.select import NETS
from src.v7.folds import NONE, bigrams, fold_name, folds_tool, load, nets_without, static
from src.v7.score import read

V6_OUTER = OUT_DIR / "v6_selection.json"
VOTES = 3


def best_windows(win, votes, meta):
    """Per tunnel and held-out network: its 60-second windows, the best vote and the percentiles of its best window."""
    w, rows = win.loc[votes.index, ["id", "n_queries", "n_unique"]], []
    for net in (*NETS[:3], "GraphTunnel"):
        o = NONE if net == "GraphTunnel" else net
        for tool in meta["tool"].fillna(NONE).unique():
            t = folds_tool(tool)
            own = w["id"].isin(meta.loc[meta["tool"].fillna(NONE) == tool, "id"])
            f = fold_name(o, t)
            x = w[own].assign(votes=votes.loc[own, f], name=votes.loc[own, f"name|{f}"], volume=votes.loc[own, f"volume|{f}"])
            x["low"] = x[["name", "volume"]].min(axis=1)
            b = x.sort_values(["votes", "low"], ascending=False).drop_duplicates("id").set_index("id")
            b["windows"] = x.groupby("id").size()
            rows.append(b.assign(net=net))
    return pd.concat(rows).reset_index()


def reason_v3(x):
    """In words. The rule needs both percentiles above about 99%."""
    name, volume = x["name"] < 0.985, x["volume"] < 0.985
    return np.select([x["windows"] == 0, x["votes"] >= VOTES, name & volume, name, volume],
                     ["no minute with 5 queries", "caught", "names and volume look normal", "names look normal", "volume looks normal"], "just under the limit")


def reason_v6(u, data, net, rule):
    """Per tunnel: caught, or the first condition of the rule that failed."""
    stat = rule["stats"][0]
    level = max(data.level[s][stat] for s in data.sites[net]) * rule["m"]
    g = u.groupby("id")
    high = u[u[stat] >= level].groupby("id").size().reindex(g.size().index, fill_value=0)
    caught = data.caught(net, u, rule).reindex(high.index).notna()
    hours, most = g["hour"].nunique(), g[stat].max()
    why = np.select([caught, hours < rule["k"], most < level], ["caught", f"active in fewer than {rule['k']} hours", "too few different names"], "over the limit, but not for long enough")
    return pd.DataFrame({"v6": why, "hours": hours, "most_names": most, "limit": level})


def name_shap(win, pairs, names, tunnels, net, tool):
    """Mean SHAP value of every name feature over the windows of some tunnels (mean of the seeds), and the mean score."""
    w = win[(win["length"] == 60) & win["id"].isin(tunnels)]
    p = pairs[pairs["window"].isin(w.index)]
    if len(p) > 20_000:
        p = p.sample(20_000, random_state=42)
    used, inv = np.unique(p["sub"], return_inverse=True)
    subs, o = names["sub"].iloc[used].tolist(), NONE if net == "GraphTunnel" else net
    st, total = static(subs), {}
    for seed in SEEDS:
        fold = load(seed)
        i = fold["config"][o, tool][0]
        m = fold["namers"][nets_without(o), tool, i]
        X = np.hstack([st, bigrams({(nets_without(o), 0, 0): m}, subs)[nets_without(o)]]).astype(np.float32)[:, m.cols]
        s = shap_values_positive(m.model, X, NAME_CONFIGS[i]["family"])[inv]
        for f, v in zip(m.features, s.mean(axis=0)):
            total[f] = total.get(f, 0) + float(v) / len(SEEDS)
    return total


def main():
    import json
    part = "tunnels_dev"
    meta, win = read(part, "meta"), read(part, "windows")
    b = best_windows(win, read(part, "votes"), meta)
    grid = meta.merge(pd.DataFrame({"net": NETS}), how="cross").merge(b, on=["id", "net"], how="left").fillna({"windows": 0, "votes": 0})
    grid["v3"] = reason_v3(grid)
    units, data = read(part, "units"), Networks(pd.read_parquet(v6t.folder() / "benign.parquet"))
    outer = json.loads(V6_OUTER.read_text(encoding="utf-8"))["outer"]
    six = pd.concat([reason_v6(units, data, n, RULES[outer[n]["rule"]]).assign(net=n) for n in NETS]).reset_index()
    grid = grid.merge(six, on=["id", "net"], how="left").fillna({"v6": "fewer than 5 queries"})
    grid["missed_by_both"] = (grid["v3"] != "caught") & (grid["v6"] != "caught")
    cols = ["set", "tool", "lab", "capture", "cell", "rate", "net", "queries", "names", "windows", "votes", "name", "volume", "v3", "hours", "most_names", "limit", "v6", "missed_by_both"]
    grid.loc[grid["set"].isin(["recorded"]) | grid["missed_by_both"], cols].round(4).to_csv(OUT_DIR / "v7_errors_tunnels.csv", index=False)
    s = [grid.groupby(["set", "net", "tool" if d == "tool" else "cell"]).agg(
            tunnels=("id", "size"), v3=("v3", lambda x: (x == "caught").mean()), v6=("v6", lambda x: (x == "caught").mean()), both_miss=("missed_by_both", "mean"),
            why_v3=("v3", lambda x: x[x != "caught"].mode().iloc[0] if (x != "caught").any() else "-"),
            why_v6=("v6", lambda x: x[x != "caught"].mode().iloc[0] if (x != "caught").any() else "-")).reset_index().rename(columns={d: "group"})
         for d in ("tool", "cell")]
    s[0] = s[0][s[0]["set"].isin(["recorded", "slow tools", "tool bursts"])]
    pd.concat(s, ignore_index=True).round(3).to_csv(OUT_DIR / "v7_errors_summary.csv", index=False)
    pairs, names, rows = read(part, "pairs"), read(part, "names"), []
    for (net, tool), g in grid[(grid["set"] == "recorded") & (grid["windows"] > 0)].groupby(["net", "tool"]):
        miss = g.loc[g["v3"] != "caught", "id"]
        if len(miss):
            t = folds_tool(tool)
            for kind, ids in (("missed", miss), ("caught", g.loc[g["v3"] == "caught", "id"])):
                if len(ids):
                    rows += [{"net": net, "tool": tool, "tunnels": len(ids), "kind": kind, "feature": f, "shap": v} for f, v in name_shap(win, pairs, names, ids, net, t).items()]
    pd.DataFrame(rows).round(4).to_csv(OUT_DIR / "v7_errors_shap.csv", index=False)
    print(pd.concat(s, ignore_index=True).round(3).to_string())


if __name__ == "__main__":
    main()
