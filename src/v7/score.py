"""Scores that the layers of v7 start from, for one folder of src.data.build_v7_tables (docs/v7_plan.md).

votes.parquet: for every 60-second window, how many of the five seeds of v3 alert, per fold
(held-out network, held-out tool), and the two percentiles of v3 (mean of the seeds).
layers.parquet: for every window of 5 or 10 minutes, the name layer of v3 (mean of the seeds),
per set of training networks, held-out tool and configuration. Only the checks read it; it is
not made for the outer tunnels.
A benign stream is only scored by models that never saw its network. Nothing is fitted here.

Run from the project root:  python -m src.v7.score benign_1 benign_2 ...
"""
import gc
import sys
import time

import numpy as np
import pandas as pd

from src.v3.core import SMOOTH
from src.v3.pipeline import NETS, SEEDS, volume_features
from src.v7.folds import NONE, bigrams, fold_name, folder, load, nets_without, static

BLOCK = 600_000


def read(name, part):
    return pd.read_parquet(folder() / name / f"{part}.parquet")


def key_name(nets, tool, i):
    return f"{'+'.join(nets)}|{tool}|{i}"


def blocks(win, pairs, tool):
    """(held-out tools, positions of windows) with at most BLOCK pairs together. A tunnel only needs the models
    without its own tool and those with every tool; benign windows need all (tool is None)."""
    n = np.bincount(pairs["window"], minlength=len(win))
    for x in [None] if tool is None else sorted(tool.unique()):
        rows = np.arange(len(win)) if x is None else np.flatnonzero(tool == x)
        part = np.cumsum(n[rows]) // BLOCK
        for b in np.unique(part):
            yield None if x is None else {x, NONE}, rows[part == b]


def score_block(win, pairs, subs, net, tools):
    """Votes and percentiles of the 60-second windows, and name layers of the longer ones. pairs: rows of win."""
    count = win["n_unique"].to_numpy(float)
    short = (win["length"] == 60).to_numpy()
    w, s, n = pairs["window"].to_numpy(), pairs["sub"].to_numpy(), pairs["n_names"].to_numpy(float)
    F, st, empty = volume_features(win[short]), static(subs), np.array([len(x) == 0 for x in subs])
    votes, pct, layers = {}, {}, {}
    for seed in SEEDS:
        fold = load(seed)
        B, volume, name = bigrams(fold["namers"], subs), {}, {}
        for (nets, t, i), m in fold["namers"].items():
            if net not in nets and (tools is None or t in tools):       # never a model that saw this network
                x = np.bincount(w, weights=n * m.score(st, B[nets], empty)[s], minlength=len(win)) / (count + SMOOTH)
                name[nets, t, i] = x[short]
                layers[key_name(nets, t, i)] = layers.get(key_name(nets, t, i), 0) + (x[~short] / len(SEEDS)).astype(np.float32)
        for (o, t), (i, j) in fold["config"].items():
            nets, cal, f = nets_without(o), fold["cal"][o, t], fold_name(o, t)
            if net in nets or not (tools is None or t in tools) or not short.any():
                continue
            if (nets, t, j) not in volume:
                volume[nets, t, j] = fold["volumes"][nets, t, j].predict_proba(F)[:, 1].astype(float)
            a, b = cal.name(name[nets, t, i]), cal.volume(volume[nets, t, j])
            votes[f] = votes.get(f, 0) + (np.minimum(a, b) >= cal.thr["and"]).astype(np.int8)
            for q, v in (("name", a), ("volume", b)):
                pct[f"{q}|{f}"] = pct.get(f"{q}|{f}", 0) + (v / len(SEEDS)).astype(np.float32)
        del fold, B, name, volume
        gc.collect()
    return pd.DataFrame({**votes, **pct}, index=win.index[short]), pd.DataFrame(layers, index=win.index[~short])


def score(folder_name):
    win, pairs, names = (read(folder_name, x) for x in ("windows", "pairs", "names"))
    if folder_name == "tunnels_outer":
        win = win[win["length"] == 60]                           # the last rows of the table
        pairs, first = pairs[pairs["window"] >= win.index[0]], win.index[0]
        pairs, win = pairs.assign(window=pairs["window"] - first), win.reset_index(drop=True)
    net, out = win["net"].iloc[0] if "net" in win else None, []
    tool = win["id"].map(read(folder_name, "meta").set_index("id")["tool"]).fillna(NONE) if "id" in win else None
    for tools, rows in blocks(win, pairs, tool):
        at = np.full(len(win), -1)
        at[rows] = np.arange(len(rows))
        p = pairs[at[pairs["window"]] >= 0]
        used, sub = np.unique(p["sub"], return_inverse=True)
        out.append(score_block(win.iloc[rows], p.assign(window=at[p["window"]], sub=sub), names["sub"].iloc[used].tolist(), net, tools))
    for x, file in reversed(list(zip(zip(*out), ("votes", "layers")))):      # votes last: they mark the folder as done
        pd.concat(x).sort_index().to_parquet(folder() / folder_name / f"{file}.parquet")


if __name__ == "__main__":
    for part in sys.argv[1:]:
        if not (folder() / part / "votes.parquet").exists():
            begin = time.time()
            score(part)
            print(f"{part}: {time.time() - begin:.0f} s", flush=True)
            gc.collect()
