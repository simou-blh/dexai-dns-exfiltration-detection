"""Reads the raw outer test of v7 and applies the three conditions of docs/v7_plan.md, section 6. Fits nothing.

Writes results/tables/v7_summary.csv (per network) and v7_verdict.json.   Run:  python -m src.v7.summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7.bench import SETS, detection
from src.v7.folds import NONE

METHODS = ("v3", "v6", "v3+v6", "burst layer", "v3+v6+burst, any", "v7")
BUDGET, GAIN, LOSS, OLD = 0.01, 0.02, 0.05, "v3+v6"


def table(benign, tunnels):
    """Per network and method: false positives with every tool known, the worst fold without a tool, and detection
    of every tunnel by the detector that was built without its tool."""
    b = benign.assign(fpr=benign["malicious"] / benign["units"], review=benign["review"] / benign["units"])
    out = b[b["held_tool"] == NONE].set_index(["net", "method"])[["units", "fpr", "review"]]
    out["fpr_worst_tool_fold"] = b.groupby(["net", "method"])["fpr"].max()
    d = detection(tunnels)
    return out.join(d.pivot(index=["net", "method"], columns="set", values="malicious")[list(SETS)]).join(
        d.groupby(["net", "method"])["malicious"].mean().rename("mean_detection")).reset_index()


def verdict(s):
    x = s.pivot(index="net", columns="method")
    fpr, old = x["fpr"]["v7"], x["fpr"][OLD]
    mean = {m: float(x["mean_detection"][m].mean()) for m in ("v7", OLD)}
    change = {k: round(float((x[k]["v7"] - x[k][OLD]).mean()), 4) for k in SETS}
    ok = {"false_positives": bool(((fpr < BUDGET) | ((old >= BUDGET) & (fpr <= old))).all()),
          "detection": mean["v7"] - mean[OLD] >= GAIN, "no_set_loses": min(change.values()) >= -LOSS}
    return {"conditions": ok, "v7_beats_v3_and_v6": all(ok.values()), "mean_detection": {k: round(v, 4) for k, v in mean.items()}, "change_per_set": change}


def main():
    s = table(*(pd.read_csv(OUT_DIR / f"v7_outer_{n}.csv") for n in ("benign", "tunnels")))
    s["order"] = s["net"].map({n: i for i, n in enumerate(NETS)}) * 10 + s["method"].map({m: i for i, m in enumerate(METHODS)})
    s = s.sort_values("order").drop(columns="order").round(5)
    s.to_csv(OUT_DIR / "v7_summary.csv", index=False)
    write_json(OUT_DIR / "v7_verdict.json", verdict(s))
    print(s.round(4).to_string(index=False))
    print(s.groupby("method", sort=False)[["fpr", "review", *SETS, "mean_detection"]].mean().round(3).to_string())
    print((OUT_DIR / "v7_verdict.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
