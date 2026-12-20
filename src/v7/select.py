"""Selection of detector v7 (docs/v7_plan.md, section 5). Commit its outputs before the outer test.

Reads the development tunnels only. For each held-out network, and within it for each held-out
tool, a configuration is chosen on the other networks and the other tools; "final" uses the four
networks and all tools. Writes results/tables/v7_inner.csv and v7_selection.json.

Run from the project root:  python -m src.v7.select
"""
import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.select import NETS
from src.v7 import core
from src.v7.bench import HELD, Bench, detection, without
from src.v7.folds import NONE

SELECTION, MARGIN = OUT_DIR / "v7_selection.json", 0.008


def choose(benign, tunnels, tool=NONE):
    """Best configuration of the inner runs, the tunnels of `tool` left out. Order of the plan: false
    positives under the margin in every network, mean detection of the five sets, then fewest false positives."""
    b = benign[(benign["held_tool"] == NONE) & benign["method"].isin(range(len(core.CONFIGS)))]
    t = tunnels[(tunnels["held_tool"] != tool) | (tool == NONE)]
    d = detection(t[t["method"].isin(range(len(core.CONFIGS)))]).groupby(["method", "net"])["malicious"].mean().groupby("method").mean()
    s = pd.DataFrame({"worst_fpr": (b["malicious"] / b["units"]).groupby(b["method"]).max(), "review": (b["review"] / b["units"]).groupby(b["method"]).max(),
                      "detection": d}).round(5)
    s.index = s.index.astype(int)
    good = s[s["worst_fpr"] < MARGIN]
    if len(good):
        i = good.rename_axis("i").reset_index().sort_values(["detection", "worst_fpr", "review", "i"], ascending=[False, True, True, True])["i"].iloc[0]
    else:
        i = s.rename_axis("i").reset_index().sort_values(["worst_fpr", "detection", "i"], ascending=[True, False, True])["i"].iloc[0]
    i = int(i)
    return {"config": i, "label": core.label(core.CONFIGS[i]), **{c: float(v) for c, v in s.loc[i].items()}, "passed": bool(len(good))}


def main():
    if SELECTION.exists():
        raise SystemExit("the selection already exists; it is made once")
    bench, confs = Bench("dev"), dict(enumerate(core.CONFIGS))
    runs, chosen = [], {}
    for o in ("", *NETS):
        B, T = [], []
        for n in without(o):
            b, t = bench.run(n, without(o, n), o, confs)
            B.append(b)
            T.append(t)
            print(f"held out {o or 'nothing'}, judged on {n}", flush=True)
        B, T = pd.concat(B, ignore_index=True), pd.concat(T, ignore_index=True)
        chosen[o or "final"] = {t: choose(B, T, t) for t in (HELD if o else (NONE,))}
        d = detection(T).pivot(index=["net", "method"], columns="set", values="malicious").reset_index()
        f = B[B["held_tool"] == NONE].assign(fpr=lambda x: x["malicious"] / x["units"], review=lambda x: x["review"] / x["units"])
        runs.append(f[["net", "method", "units", "fpr", "review"]].merge(d, on=["net", "method"]).assign(held_out=o or "-"))
        print(o or "final", chosen[o or "final"][NONE], flush=True)
    x = pd.concat(runs, ignore_index=True)
    x["label"] = [core.label(core.CONFIGS[m]) if isinstance(m, int) else m for m in x["method"]]
    x.round(5).to_csv(OUT_DIR / "v7_inner.csv", index=False)
    write_json(SELECTION, {"margin": MARGIN, "final": chosen.pop("final")[NONE], "outer": chosen})


if __name__ == "__main__":
    main()
