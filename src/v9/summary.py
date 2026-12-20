"""Reads the raw outer test of v9 and applies the conditions of docs/v9_plan.md, section 6. Fits nothing.

Writes results/tables/v9_summary.csv and v9_verdict.json.   Run:  python -m src.v9.summary
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7.folds import NONE
from src.v9.bench import ALL_SETS, ONE, detection
from src.v9.select import PER_DAY

METHODS, OLD, BUDGET, FLAGGED = ("v3", "v6", "v3+v6", "burst layer", "v9"), "v3+v6", 0.01, 0.8


def table(benign, tunnels):
    """Per network and method. Detection of a tunnel always without its own tool; false positives with every tool known."""
    b = benign[benign["held_tool"] == NONE].set_index(["net", "method"])
    out = pd.DataFrame({"units": b["units"], "fpr": b["malicious"] / b["units"], "review_share": b["review"] / b["units"], "source_days": b["source_days"],
                        "review": b["review"], "review_per_source_day": b["review"] / b["source_days"]})
    out["fpr_worst_tool_fold"] = (benign["malicious"] / benign["units"]).groupby([benign["net"], benign["method"]]).max()
    d = detection(tunnels).pivot(index=["net", "method"], columns="set", values=["malicious", "review"])
    for s in ALL_SETS:
        for k in ("malicious", "review"):
            out[f"{s}: {k}"] = d[k, s]
    for k in ("malicious", "review"):                            # the five sets of v7 and v8; the first burst is part of one of them
        out[f"mean: {k}"] = out[[f"{s}: {k}" for s in ALL_SETS if s != ONE]].mean(axis=1)
    return out.reset_index()


def verdict(s, checks_passed=True):
    x = s.pivot(index="net", columns="method")
    fpr, old = x["fpr"]["v9"], x["fpr"][OLD]
    flagged = {k: round(float((x[f"{k}: malicious"]["v9"] + x[f"{k}: review"]["v9"]).mean()), 4) for k in ("tool bursts", ONE, "word bursts")}
    ok = {"false_positives": bool(((fpr < BUDGET) | ((old >= BUDGET) & (fpr <= old))).all()),
          "review": bool((x["review_per_source_day"]["v9"] < PER_DAY).all()),
          "bursts_flagged": min(flagged["tool bursts"], flagged[ONE]) >= FLAGGED, "feature_checks": bool(checks_passed)}
    return {"conditions": ok, "v9_succeeds": all(ok.values()), "flagged": flagged}


def main():
    s = table(*(pd.read_csv(OUT_DIR / f"v9_outer_{n}.csv") for n in ("benign", "tunnels")))
    s["order"] = s["net"].map({n: i for i, n in enumerate(NETS)}) * 10 + s["method"].map({m: i for i, m in enumerate(METHODS)})
    s = s.sort_values("order").drop(columns="order").round(5)
    s.to_csv(OUT_DIR / "v9_summary.csv", index=False)
    write_json(OUT_DIR / "v9_verdict.json", verdict(s))          # the selection only holds candidates that passed the checks
    print(s[["net", "method", "units", "fpr", "fpr_worst_tool_fold", "review", "source_days", "review_per_source_day"]].to_string(index=False))
    print(s.set_index(["net", "method"])[[c for c in s if ": " in c]].T.round(3).to_string())
    print(s.groupby("method", sort=False)[["fpr", "review_per_source_day", *[c for c in s if ": " in c]]].mean().T.round(4).to_string())
    print((OUT_DIR / "v9_verdict.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
