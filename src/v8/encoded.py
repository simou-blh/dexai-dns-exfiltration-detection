"""Counts of encoded names per window of 5 or 10 minutes, for one folder of data/processed/v7 (docs/v8_plan.md).

encoded.parquet: one row per window, one column per fold (held-out network | held-out tool) and cutoff.
A name score is the mean of the five seeds of v3. Benign traffic is only scored by models that never saw
its network, a tunnel only by models without its own tool. Nothing is fitted here.
"outer8" first makes the tunnels of the outer test, with seeds of their own, and the votes of v3 on them.

Run from the project root:  python -m src.v8.encoded benign_1 ... tunnels_dev | outer8
"""
import gc
import sys
import time

import numpy as np
import pandas as pd

from src.v3.pipeline import SEEDS
from src.v7.folds import HELD_NETS, HELD_TOOLS, NONE, bigrams, fold_name, folder, folds_tool, load, nets_without, static
from src.v7.score import blocks, read, score_block
from src.v8.core import CUTOFFS

BLOCK, OUTER = 400_000, "outer8"
OUTER_REPLAY, OUTER_SEEDS = 61, (2041, 2042)                     # new: the result on the outer tunnels of v7 led to this design


def column(fold, cutoff):
    return f"{fold}|{cutoff}"


def name_scores(subs, folds):
    """fold (network, tool) -> mean score of the five seeds, per name."""
    out, st, empty = {}, static(subs), np.array([len(x) == 0 for x in subs])
    for seed in SEEDS:
        m = load(seed)
        key = {f: (nets_without(f[0]), f[1], m["config"][f][0]) for f in folds}
        used = {k: m["namers"][k] for k in set(key.values())}
        B = bigrams(used, subs)
        p = {k: x.score(st, B[k[0]], empty) for k, x in used.items()}
        for f in folds:
            out[f] = out.get(f, 0) + p[key[f]] / len(SEEDS)
        del m, used, B, p
        gc.collect()
    return out


def encoded(name):
    win, pairs, subs = read(name, "windows"), read(name, "pairs"), read(name, "names")["sub"]
    long = (win["length"] > 60).to_numpy()
    pairs = pairs[long[pairs["window"]]]
    if "net" in win:
        groups = [([(o, t) for o in HELD_NETS for t in HELD_TOOLS if win["net"].iloc[0] not in nets_without(o)], pairs)]
    else:
        fold = win["id"].map(read(name, "meta").set_index("id")["tool"].fillna(NONE).map(folds_tool)).to_numpy(object)[pairs["window"]]
        groups = [([(o, t) for o in HELD_NETS], pairs[fold == t]) for t in np.unique(fold)]
    out = {}
    for folds, p in groups:
        used, at = np.unique(p["sub"], return_inverse=True)
        w, n = p["window"].to_numpy(), p["n_names"].to_numpy(float)
        for lo in range(0, len(used), BLOCK):
            k = (at >= lo) & (at < lo + BLOCK)
            for f, s in name_scores(subs.iloc[used[lo:lo + BLOCK]].tolist(), folds).items():
                for c in CUTOFFS:
                    # one column per held-out network for tunnels (their own tool is always held out), else per network and tool
                    col = column(fold_name(*f) if "net" in win else f[0], c)
                    out[col] = out.get(col, 0) + np.bincount(w[k], weights=n[k] * (s[at[k] - lo] >= c), minlength=len(win))
    x = pd.DataFrame({c: v[long].astype(np.int32) for c, v in out.items()}, index=np.flatnonzero(long))
    x.to_parquet(folder() / name / "encoded.parquet")


def outer_tunnels():
    """Tables and v3 votes of the tunnels of the outer test, made as in v7 with other seeds."""
    from src.data import build_v7_tables as b
    from src.data.inspect_quality import ROOT, load_config
    name = f"tunnels_{OUTER}"
    if not (folder() / name / "meta.parquet").exists():
        b.REPLAY[OUTER], b.SEEDS[OUTER] = OUTER_REPLAY, OUTER_SEEDS
        b.tunnels(ROOT / load_config()["paths"]["processed_dir"], OUTER)
        gc.collect()
    if (folder() / name / "votes.parquet").exists():
        return
    win, pairs, subs = (read(name, x) for x in ("windows", "pairs", "names"))
    win = win[win["length"] == 60]                               # the last rows of the table
    first = win.index[0]
    pairs = pairs[pairs["window"] >= first]
    pairs, win, out = pairs.assign(window=pairs["window"] - first), win.reset_index(drop=True), []
    tool = win["id"].map(read(name, "meta").set_index("id")["tool"]).fillna(NONE)
    for tools, rows in blocks(win, pairs, tool):
        at = np.full(len(win), -1)
        at[rows] = np.arange(len(rows))
        p = pairs[at[pairs["window"]] >= 0]
        used, sub = np.unique(p["sub"], return_inverse=True)
        out.append(score_block(win.iloc[rows], p.assign(window=at[p["window"]], sub=sub), subs["sub"].iloc[used].tolist(), None, tools)[0])
    pd.concat(out).sort_index().to_parquet(folder() / name / "votes.parquet")


if __name__ == "__main__":
    for part in sys.argv[1:]:
        begin = time.time()
        if part == OUTER:
            outer_tunnels()
            part = f"tunnels_{OUTER}"
        if not (folder() / part / "encoded.parquet").exists():
            encoded(part)
        print(f"{part}: {time.time() - begin:.0f} s", flush=True)
        gc.collect()
