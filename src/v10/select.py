"""Selection of detector v10 on the development tunnels (docs/v10_plan.md, section 5). Commit its outputs before the outer test.

Writes results/tables/v10_inner.csv and v10_selection.json.   Run:  python -m src.v10.select
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7.folds import NONE
from src.v10 import core
from src.v10.bench import HELD, Bench10, detection, without
from src.v10.checks import passed

SELECTION, ADDED, BUDGET = OUT_DIR / "v10_selection.json", 0.001, 0.01


def choose(benign, tunnels, tool=NONE):
    """Best candidate of the inner runs for one held-out tool: its tunnels are left out, and the false positives are those of the layers fitted without it."""
    b = benign[benign["held_tool"] == tool]
    fpr = b.assign(fpr=b["malicious"] / b["units"]).pivot(index="net", columns="method", values="fpr")
    ids = [m for m in fpr.columns if isinstance(m, int)]
    d = detection(tunnels[(tunnels["held_tool"] != tool) | (tool == NONE)]).groupby(["method", "net"])["malicious"].mean().groupby("method").mean()
    old = fpr["v3+v6"]
    added = fpr[ids].sub(old, axis=0).max().astype(float).round(9)
    under = ((fpr[ids] < BUDGET) | (old >= BUDGET).to_numpy()[:, None]).all()
    s = pd.DataFrame({"added_fpr": added, "ok": (added <= ADDED) & under, "malicious": d[ids].astype(float).round(9)}).rename_axis("i").reset_index()
    s["encoded"], s["trees"] = ([core.CONFIGS[i][k] == v for i in s["i"]] for k, v in (("encoded", True), ("model", "trees")))
    if s["ok"].any():
        r = s[s["ok"]].sort_values(["malicious", "added_fpr", "encoded", "trees", "i"], ascending=[False, True, True, True, True]).iloc[0]
    else:
        r = s.sort_values(["added_fpr", "malicious", "i"], ascending=[True, False, True]).iloc[0]
    i = int(r["i"])
    return {"config": i, "label": core.label(core.CONFIGS[i]), "added_fpr": round(float(r["added_fpr"]), 6), "malicious": round(float(r["malicious"]), 6),
            "malicious_v3_v6": round(float(d["v3+v6"]), 6), "passed": bool(r["ok"])}


def main():
    if SELECTION.exists():
        raise SystemExit("the selection already exists; it is made once")
    features = passed()
    if not set(features) & set(core.STRUCTURE):
        raise SystemExit("no structure feature passed the checks; v10 fails here")
    confs = {i: c for i, c in enumerate(core.CONFIGS) if not c["encoded"] or "encoded" in features}
    print(features, len(confs), "candidates", flush=True)
    bench, runs, chosen = Bench10("dev", features), [], {}
    for o in ("", *NETS):
        B, T = (pd.concat(x, ignore_index=True) for x in zip(*(bench.run(n, without(o, n), o, confs) for n in without(o))))
        chosen[o or "final"] = {t: choose(B, T, t) for t in (HELD if o else (NONE,))}
        d = detection(T).pivot(index=["net", "method"], columns="set", values="malicious")
        f = B[B["held_tool"] == NONE].assign(fpr=lambda x: x["malicious"] / x["units"], review_per_source_day=lambda x: x["review"] / x["source_days"])
        runs.append(f[["net", "method", "units", "malicious", "fpr", "review_per_source_day"]].merge(d.reset_index(), on=["net", "method"]).assign(held_out=o or "-"))
        bench.model.cache_clear()
        bench.limits.cache_clear()
        print(o or "final", chosen[o or "final"][NONE], flush=True)
    x = pd.concat(runs, ignore_index=True)
    x["label"] = [core.label(core.CONFIGS[m]) if isinstance(m, int) else m for m in x["method"]]
    x.round(5).to_csv(OUT_DIR / "v10_inner.csv", index=False)
    write_json(SELECTION, {"added_fpr_allowed": ADDED, "features": features, "candidates": len(confs), "final": chosen.pop("final")[NONE], "outer": chosen})


if __name__ == "__main__":
    main()
