"""Selection of detector v9 on the development tunnels (docs/v9_plan.md, section 5). Commit its outputs before the outer test.

Writes results/tables/v9_inner.csv and v9_selection.json.   Run:  python -m src.v9.select
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7.folds import NONE
from src.v9 import core
from src.v9.bench import HELD, Bench9, detection, without
from src.v9.checks import passed

SELECTION, ADDED, PER_DAY = OUT_DIR / "v9_selection.json", 0.001, 5.0


def choose(benign, tunnels, tool=NONE):
    """Best candidate of the inner runs, the tunnels of `tool` left out."""
    b = benign[benign["held_tool"] == NONE]
    b = b.assign(fpr=b["malicious"] / b["units"], per_day=b["review"] / b["source_days"])
    fpr, day = (b.pivot(index="net", columns="method", values=v) for v in ("fpr", "per_day"))
    ids = [m for m in fpr.columns if isinstance(m, int)]
    d = detection(tunnels[(tunnels["held_tool"] != tool) | (tool == NONE)]).groupby(["method", "net"])[["malicious", "review"]].mean().groupby("method").mean()
    added = fpr[ids].sub(fpr["v3+v6"], axis=0).max().astype(float).round(9)
    ok = added <= ADDED
    can = [n for n in day.index if (day.loc[n, ids][ok] < PER_DAY).any()]
    s = pd.DataFrame({"added_fpr": added, "ok": ok & (day.loc[can, ids] < PER_DAY).all(), "flagged": (d["malicious"] + d["review"])[ids].astype(float).round(9),
                      "malicious": d["malicious"][ids].astype(float).round(9), "per_day": day[ids].max().astype(float).round(9)})
    s["floor"] = [core.CONFIGS[i]["floor"] for i in ids]
    s = s.rename_axis("i").reset_index()
    if s["ok"].any():
        r = s[s["ok"]].sort_values(["flagged", "malicious", "per_day", "floor", "i"], ascending=[False, False, True, False, True]).iloc[0]
    else:
        r = s.sort_values(["added_fpr", "flagged", "i"], ascending=[True, False, True]).iloc[0]
    i = int(r["i"])
    return {"config": i, "label": core.label(core.CONFIGS[i]), **{k: round(float(r[k]), 6) for k in ("added_fpr", "flagged", "malicious", "per_day")},
            "flagged_v3_v6": round(float(d.loc["v3+v6"].sum()), 6), "review_limit_impossible_in": [n for n in day.index if n not in can], "passed": bool(r["ok"])}


def main():
    if SELECTION.exists():
        raise SystemExit("the selection already exists; it is made once")
    good = passed()
    if not good:
        raise SystemExit("no candidate passed the checks; v9 fails here")
    confs = {i: c for i, c in enumerate(core.CONFIGS) if i in good}
    print(f"{len(confs)} of {len(core.CONFIGS)} candidates", flush=True)
    bench, runs, chosen = Bench9("dev"), [], {}
    for o in ("", *NETS):
        B, T = (pd.concat(x, ignore_index=True) for x in zip(*(bench.run(n, without(o, n), o, confs) for n in without(o))))
        chosen[o or "final"] = {t: choose(B, T, t) for t in (HELD if o else (NONE,))}
        d = detection(T).assign(flagged=lambda x: x["malicious"] + x["review"]).pivot(index=["net", "method"], columns="set", values=["malicious", "flagged"])
        d.columns = [f"{s}: {k}" for k, s in d.columns]
        f = B[B["held_tool"] == NONE].assign(fpr=lambda x: x["malicious"] / x["units"], review_per_source_day=lambda x: x["review"] / x["source_days"])
        runs.append(f[["net", "method", "units", "fpr", "review_per_source_day"]].merge(d.reset_index(), on=["net", "method"]).assign(held_out=o or "-"))
        print(o or "final", chosen[o or "final"][NONE], flush=True)
    x = pd.concat(runs, ignore_index=True)
    x["label"] = [core.label(core.CONFIGS[m]) if isinstance(m, int) else m for m in x["method"]]
    x.round(5).to_csv(OUT_DIR / "v9_inner.csv", index=False)
    write_json(SELECTION, {"added_fpr_allowed": ADDED, "review_per_source_day_allowed": PER_DAY, "candidates": len(confs), "final": chosen.pop("final")[NONE], "outer": chosen})


if __name__ == "__main__":
    main()
