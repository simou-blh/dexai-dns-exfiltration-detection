"""Structure features of every 10-minute window, and the tunnels of the outer test (docs/v10_plan.md). Git-ignored output.

structure.parquet, one per folder of data/processed/v7: one row per window with at least 8 names, indexed as in
windows.parquet. Names are whole here (the tables of v7 cut them at 41 characters). Nothing is fitted.

Run from the project root:  python -m src.v10.tables outer | benign | tunnels_dev | tunnels_outer10
"""
import gc
import sys
import time

import numpy as np
import pandas as pd

from src.data import build_v6_tables as v6t
from src.data import build_v7_tables as b
from src.data.inspect_quality import ROOT, load_config
from src.v4.longwin import registered_domain
from src.v7.folds import folder
from src.v7.score import read
from src.v8 import encoded
from src.v10 import core

OUTER, OUTER_REPLAY, OUTER_SEEDS = "outer10", 81, (2061, 2062)


def whole(name):
    """(subdomain part, registered domain); registered_domain itself cuts the first one at 41 characters."""
    domain = registered_domain(name)[1]
    q = name.rstrip(".")
    if q == domain:
        return "", domain
    return q.removesuffix("." + domain), domain                  # a name without a known suffix (domain "-") stays as it is


def structure(ts, src, names):
    """Windows of one stream with their structure features. src: integers; names: lower case. Rows as in build_v7_tables.windows."""
    ts, src = np.asarray(ts, float), np.asarray(src).astype(np.int64)
    code, uniq = pd.factorize(np.asarray(names, dtype=object))
    parts = [whole(q) for q in uniq]
    dom = pd.factorize(np.array([p[1] for p in parts], dtype=object))[0][code]
    return rows(ts, src, dom, code, [p[0] for p in parts])


def rows(ts, src, dom, code, subs):
    w, p = b.windows(ts, src, dom, code, core.LENGTH)
    first, last = np.searchsorted(p["window"], np.arange(len(w))), np.searchsorted(p["window"], np.arange(len(w)), "right")
    name, at = p["name"].to_numpy(), np.flatnonzero(last - first >= core.MIN_NAMES)
    out = [core.structure([subs[x] for x in name[first[k]:min(last[k], first[k] + core.MAX_NAMES)]]) for k in at]
    return w, pd.DataFrame(out, index=at, columns=core.STRUCTURE, dtype=float)


def save(name, w, x):
    """Puts the rows at the index of the stored table, after checking that the windows are the same."""
    old = read(name, "windows")
    old = old[old["length"] == core.LENGTH]
    if not all(np.array_equal(old[c].to_numpy(), w[c].to_numpy()) for c in ("n_queries", "n_unique")):
        raise RuntimeError(f"{name}: windows do not match")
    x.index = old.index[x.index]
    x.to_parquet(folder() / name / "structure.parquet")


def benign(proc):
    origin, n = {}, 0
    for site, _, cap, tool, ev in v6t.all_streams(proc):
        if tool != "benign":
            continue
        t0 = float(ev["ts"].min()) if cap == "wildcard" else origin.setdefault(site, float(ev["ts"].min()))
        n += 1
        save(f"benign_{n}", *structure(ev["ts"] - t0, pd.factorize(ev["src"])[0] + 10_000 * n, ev["name"]))
        print(f"benign_{n}", flush=True)
        del ev
        gc.collect()


def tunnels(proc, part):
    """Every tunnel alone. Its names have one domain of its own, as in the tables of v7."""
    wins, feats, n = [], [], 0
    for _, t, q in b.tunnel_events(proc, part):
        code, uniq = pd.factorize(q)
        zero = np.zeros(len(t), np.int64)
        w, x = rows(np.asarray(t, float), zero, zero, code, [whole(u)[0] for u in uniq])
        x.index += n
        n += len(w)
        wins.append(w)
        feats.append(x)
    save(f"tunnels_{part}", pd.concat(wins, ignore_index=True), pd.concat(feats))


if __name__ == "__main__":
    begin, proc = time.time(), ROOT / load_config()["paths"]["processed_dir"]
    b.REPLAY[OUTER], b.SEEDS[OUTER] = OUTER_REPLAY, OUTER_SEEDS
    if sys.argv[1] == "outer":                                   # made and scored by the frozen v3, with the code of v8
        encoded.OUTER, encoded.OUTER_REPLAY, encoded.OUTER_SEEDS = OUTER, OUTER_REPLAY, OUTER_SEEDS
        encoded.outer_tunnels()
        if not (folder() / f"tunnels_{OUTER}" / "encoded.parquet").exists():
            encoded.encoded(f"tunnels_{OUTER}")
    elif sys.argv[1] == "benign":
        benign(proc)
    else:
        tunnels(proc, sys.argv[1].removeprefix("tunnels_"))
    print(f"{sys.argv[1]}: {time.time() - begin:.0f} s")
