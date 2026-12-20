"""Selection of detector v8 on the development tunnels (docs/v8_plan.md, section 6). Commit its outputs before the outer test.

Writes results/tables/v8_inner.csv and v8_selection.json.   Run:  python -m src.v8.select
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7.folds import NONE
from src.v8 import core
from src.v8.bench import HELD, Bench8, detection, without
from src.v8.checks import passed

SELECTION, ADDED = OUT_DIR / "v8_selection.json", 0.001


def choose(benign, tunnels, tool=NONE):
    """Best candidate of the inner runs, the tunnels of `tool` left out."""
    b = benign[benign["held_tool"] == NONE].assign(fpr=lambda x: x["malicious"] / x["units"]).pivot(index="net", columns="method", values="fpr")
    t = tunnels[(tunnels["held_tool"] != tool) | (tool == NONE)]
    d = detection(t).groupby(["method", "net"])["malicious"].mean().groupby("method").mean()
    ids = [m for m in b.columns if isinstance(m, int)]
    s = pd.DataFrame({"added_fpr": b[ids].sub(b["v3+v6"], axis=0).max().astype(float), "worst_fpr": b[ids].max().astype(float), "detection": d[ids].astype(float)}).round(6)
    s["floor"] = [core.CONFIGS[i]["floor"] for i in ids]
    s = s.rename_axis("i").reset_index()
    good = s[s["added_fpr"] <= ADDED]
    if len(good):
        r = good.sort_values(["detection", "added_fpr", "floor", "i"], ascending=[False, True, False, True]).iloc[0]
    else:
        r = s.sort_values(["added_fpr", "detection", "i"], ascending=[True, False, True]).iloc[0]
    i = int(r["i"])
    return {"config": i, "label": core.label(core.CONFIGS[i]), "added_fpr": float(r["added_fpr"]), "worst_fpr": float(r["worst_fpr"]),
            "detection": float(r["detection"]), "detection_v3_v6": round(float(d["v3+v6"]), 6), "passed": bool(len(good))}


def main():
    if SELECTION.exists():
        raise SystemExit("the selection already exists; it is made once")
    variants, checks_passed = passed()
    confs = {i: c for i, c in enumerate(core.CONFIGS) if core.variant(c) in variants}
    print(f"{len(confs)} of {len(core.CONFIGS)} candidates", flush=True)
    bench, runs, chosen = Bench8("dev"), [], {}
    for o in ("", *NETS):
        B, T = (pd.concat(x, ignore_index=True) for x in zip(*(bench.run(n, without(o, n), o, confs) for n in without(o))))
        chosen[o or "final"] = {t: choose(B, T, t) for t in (HELD if o else (NONE,))}
        d = detection(T).pivot(index=["net", "method"], columns="set", values="malicious").reset_index()
        f = B[B["held_tool"] == NONE].assign(fpr=lambda x: x["malicious"] / x["units"], review=lambda x: x["review"] / x["units"])
        runs.append(f[["net", "method", "units", "fpr", "review"]].merge(d, on=["net", "method"]).assign(held_out=o or "-"))
        print(o or "final", chosen[o or "final"][NONE], flush=True)
    x = pd.concat(runs, ignore_index=True)
    x["label"] = [core.label(core.CONFIGS[m]) if isinstance(m, int) else m for m in x["method"]]
    x.round(5).to_csv(OUT_DIR / "v8_inner.csv", index=False)
    write_json(SELECTION, {"added_fpr_allowed": ADDED, "checks_passed": checks_passed, "candidates": len(confs), "final": chosen.pop("final")[NONE], "outer": chosen})


if __name__ == "__main__":
    main()
