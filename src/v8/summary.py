"""Reads the raw outer test of v8 and applies the four conditions of docs/v8_plan.md, section 7. Fits nothing.

Writes results/tables/v8_summary.csv and v8_verdict.json.   Run:  python -m src.v8.summary
"""
import json

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7.bench import SETS
from src.v7.summary import BUDGET, GAIN, LOSS, OLD, table
from src.v8.select import SELECTION

METHODS = ("v3", "v6", "v3+v6", "burst layer", "v8")


def verdict(s, checks_passed):
    x = s.pivot(index="net", columns="method")
    fpr, old = x["fpr"]["v8"], x["fpr"][OLD]
    mean = {m: float(x["mean_detection"][m].mean()) for m in ("v8", OLD)}
    change = {k: round(float((x[k]["v8"] - x[k][OLD]).mean()), 4) for k in SETS}
    ok = {"false_positives": bool(((fpr < BUDGET) | ((old >= BUDGET) & (fpr <= old))).all()),
          "detection": mean["v8"] - mean[OLD] >= GAIN, "no_set_loses": min(change.values()) >= -LOSS, "feature_checks": bool(checks_passed)}
    return {"conditions": ok, "v8_beats_v3_and_v6": all(ok.values()), "mean_detection": {k: round(v, 4) for k, v in mean.items()}, "change_per_set": change}


def main():
    s = table(*(pd.read_csv(OUT_DIR / f"v8_outer_{n}.csv") for n in ("benign", "tunnels")))
    s["order"] = s["net"].map({n: i for i, n in enumerate(NETS)}) * 10 + s["method"].map({m: i for i, m in enumerate(METHODS)})
    s = s.sort_values("order").drop(columns="order").round(5)
    s.to_csv(OUT_DIR / "v8_summary.csv", index=False)
    write_json(OUT_DIR / "v8_verdict.json", verdict(s, json.loads(SELECTION.read_text(encoding="utf-8"))["checks_passed"]))
    print(s.round(4).to_string(index=False))
    print(s.groupby("method", sort=False)[["fpr", "review", *SETS, "mean_detection"]].mean().round(3).to_string())
    print((OUT_DIR / "v8_verdict.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
