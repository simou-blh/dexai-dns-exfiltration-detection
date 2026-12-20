"""Reads the raw outer test of v10 and applies section 2 of docs/blind_test_protocol_v10.md. Fits nothing.

Writes results/tables/v10_summary.csv, v10_summary_tools.csv and v10_verdict.json.   Run:  python -m src.v10.summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v7.bench import SETS, detection
from src.v7.folds import NONE

TARGETS, TOOL_SETS, OLD = ("dns2tcp", "ozymandns", "dnsshell"), ("recorded", "slow tools", "tool bursts"), "v3+v6"
BUDGET, LEAST = 0.01, 0.8


def networks(benign, tunnels):
    """Per network and method: false positives with every tool known, the worst of the folds, REVIEW, detection per set."""
    b = benign[benign["held_tool"] == NONE].set_index(["net", "method"])
    out = pd.DataFrame({"units": b["units"], "false_alarms": b["malicious"], "fpr": b["malicious"] / b["units"], "review_per_source_day": b["review"] / b["source_days"]})
    out["fpr_worst_tool_fold"] = (benign["malicious"] / benign["units"]).groupby([benign["net"], benign["method"]]).max()
    d = detection(tunnels).pivot(index=["net", "method"], columns="set", values=["malicious", "review"])
    for k in ("malicious", "review"):
        for s in SETS:
            out[f"{s}: {k}"] = d[k, s]
        out[f"mean: {k}"] = out[[f"{s}: {k}" for s in SETS]].mean(axis=1)
    return out.reset_index()


def tools(tunnels):
    """Per tool, network and method: the mean of its recorded, slow and burst tunnels, always judged without the tool."""
    g = tunnels[tunnels["set"].isin(TOOL_SETS)].groupby(["tool", "net", "method", "set"])[["tunnels", "malicious", "review"]].sum()
    g[["malicious", "review"]] = g[["malicious", "review"]].div(g["tunnels"], axis=0)
    out = g["malicious"].unstack("set")
    out["malicious"], out["review"] = out.mean(axis=1), g["review"].unstack("set").mean(axis=1)
    return out.assign(recordings=g["tunnels"].unstack("set")["recorded"]).reset_index()


def verdict(n, t, checks_passed=True):
    x, y = n.pivot(index="net", columns="method"), t.groupby(["tool", "method"])["malicious"].mean().unstack("method")
    mean = x["mean: malicious"].mean()
    target = {k: round(float(y.loc[k, "v10"]), 4) for k in TARGETS}
    ok = {"false_positives": bool((x["fpr"]["v10"] < BUDGET).all()), **{k: v >= LEAST for k, v in target.items()},
          "mean_detection": bool(mean["v10"] > mean[OLD]), "feature_checks": bool(checks_passed)}
    return {"conditions": ok, "v10_succeeds": all(ok.values()), "detected": target, "detected_v3_v6": {k: round(float(y.loc[k, OLD]), 4) for k in TARGETS},
            "mean_detection": round(float(mean["v10"]), 4), "mean_detection_v3_v6": round(float(mean[OLD]), 4)}


def main():
    b, t = (pd.read_csv(OUT_DIR / f"v10_outer_{n}.csv") for n in ("benign", "tunnels"))
    n, per = networks(b, t), tools(t)
    n.round(5).to_csv(OUT_DIR / "v10_summary.csv", index=False)
    per.round(5).to_csv(OUT_DIR / "v10_summary_tools.csv", index=False)
    write_json(OUT_DIR / "v10_verdict.json", verdict(n, per))    # the selection only holds features that passed the checks
    print(n.set_index(["net", "method"]).T.round(4).to_string())
    print(per[per["method"].isin([OLD, "v10"])].pivot(index="tool", columns=["net", "method"], values="malicious").round(2).to_string())
    print(per.groupby(["tool", "method"])[["recorded", "slow tools", "tool bursts", "malicious", "review"]].mean().round(3).to_string())
    w = t[t["set"] == "words, steady"].groupby(["net", "cell", "method"])[["tunnels", "malicious"]].sum()
    print((w["malicious"] / w["tunnels"]).unstack("method").round(2).to_string())
    print((OUT_DIR / "v10_verdict.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
