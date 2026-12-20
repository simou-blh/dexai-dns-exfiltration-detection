"""Detector v3 refitted without one network and without one tool, for the development of v7 (docs/v7_plan.md).

v3 is frozen: this uses its code, seeds and committed configurations and changes nothing.
A fold is (held-out network or "-", held-out tool or "-"). The folds of the v3 outer test
must give exactly its thresholds (results/tables/v3_benign.csv), or the program stops.
Only light models are kept, in data/processed/v7/folds_<seed>.joblib (git-ignored).

Run from the project root, one seed at a time:  python -m src.v7.folds 42
"""
import gc
import json
import sys
import time

import joblib
import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel import layers as la
from src.v3.core import Corpus
from src.v3.pipeline import (NAME_CONFIGS, NET_SETS, NETS, TOOLS, VOLUME_CONFIGS, Calibration, Data, NameSet, fit_volume,
                             others, volume_layer)

NONE = "-"
ALL = tuple(NETS)
HELD_NETS, HELD_TOOLS = (*NETS, NONE), (*TOOLS, NONE)


def folder():
    return ROOT / load_config()["paths"]["processed_dir"] / "v7"


def nets_without(*held):
    return tuple(n for n in NETS if n not in held)


def fold_name(net, tool):
    return f"{net}|{tool}"


def folds_tool(tool):
    """The fold without this tool; a tool that v3 never saw needs no fold of its own."""
    return tool if tool in TOOLS else NONE


class Namer:
    """Name model of one (networks, held-out tool, configuration), without its training data."""

    def __init__(self, names, model):
        self.lm, self.cols, self.features, self.model = names.lm, names.cols, names.features, model

    def score(self, static, bigram, empty):
        p = self.model.predict_proba(np.hstack([static, bigram]).astype(np.float32)[:, self.cols])[:, 1].astype(float)
        p[empty] = 0.0
        return p


def config(choice, tool, net):
    """(name configuration, volume configuration). Without a held-out tool or network of v3: its final ones."""
    c = choice["final"] if NONE in (tool, net) else choice["outer"][tool][net]
    return c["name"], c["volume"]


def fit_seed(data, choice, seed):
    """namers and volumes by (networks, tool, configuration), and one calibration per fold."""
    needed = {(nets, t, config(choice, t, o)) for o in HELD_NETS for t in HELD_TOOLS
              for nets in (nets_without(o), *(nets_without(o, n) for n in nets_without(o)))}
    namers, layers, volumes, volume = {}, {}, {}, {}
    for nets in (*NET_SETS, ALL):
        s = NameSet(data, nets, seed)
        for _, t, (i, _) in sorted((k for k in needed if k[0] == nets), key=str):
            if (nets, t, i) not in namers:
                tools = tuple(x for x in TOOLS if x != t)
                m = namers[nets, t, i] = Namer(s, s.fit(tools, NAME_CONFIGS[i]))
                for n in others(nets):
                    layers[nets, t, i, n] = s.layer(m.model, n)
        print(f"  {'+'.join(nets)}: names done", flush=True)
        del s
        gc.collect()
    for nets, t, (_, j) in sorted(needed, key=str):
        if (nets, t, j) not in volumes:
            m = volumes[nets, t, j] = fit_volume(data, tuple(x for x in TOOLS if x != t), nets, VOLUME_CONFIGS[j], "suffix")
            for n in others(nets):
                volume[nets, t, j, n] = volume_layer(data, m, n)
    cal = {}
    for o in HELD_NETS:
        for t in HELD_TOOLS:
            (i, j), parts = config(choice, t, o), []
            for n in nets_without(o):
                g, m = data.groups[n], nets_without(o, n)
                k = g.mask("suffix")
                parts.append((n, layers[m, t, i, n][k], volume[m, t, j, n][k], g.count[k], g.weight[k]))
            cal[o, t] = Calibration(parts)
    return {"seed": seed, "namers": namers, "volumes": volumes, "cal": cal,
            "config": {(o, t): config(choice, t, o) for o in HELD_NETS for t in HELD_TOOLS}}


def check(fold):
    """The thresholds of the committed outer test and of the final detector must come back."""
    b = pd.read_csv(OUT_DIR / "v3_benign.csv")
    b = b[(b["seed"] == fold["seed"]) & (b["key"] == "suffix") & (b["method"] == "and")].drop_duplicates(["held_out", "net"])
    bad = [(r.net, r.held_out) for r in b.itertuples() if abs(fold["cal"][r.net, r.held_out].thr["and"] - r.threshold) > 1e-12]
    ref = pd.read_csv(OUT_DIR / "v3_final_reference.csv", dtype=str).set_index("seed")
    if len(b) != len(NETS) * len(TOOLS) or repr(fold["cal"][NONE, NONE].thr["and"]) != ref.loc[str(fold["seed"]), "and_threshold_suffix"]:
        bad.append("final")
    if bad:
        raise SystemExit(f"detector v3 is not reproduced in {bad}; stop")


def load(seed):
    return joblib.load(folder() / f"folds_{seed}.joblib")


def bigrams(namers, subs):
    """Character features of new names for every set of networks of one seed."""
    corpus, out = Corpus(subs), {}
    for (nets, _, _), m in namers.items():
        if nets not in out:
            out[nets] = m.lm.features(corpus)
    return out


def static(subs, chunk=100_000):
    return np.vstack([la.static_features(subs[i:i + chunk]).astype(np.float32) for i in range(0, len(subs), chunk)])


def main(seeds):
    folder().mkdir(exist_ok=True)
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))
    todo = [s for s in seeds if not (folder() / f"folds_{s}.joblib").exists()]
    data = Data() if todo else None
    for seed in todo:
        t0 = time.time()
        fold = fit_seed(data, choice, seed)
        check(fold)
        joblib.dump(fold, folder() / f"folds_{seed}.joblib", compress=3)
        print(f"seed {seed}: reproduced the committed thresholds, {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    from src.v7.folds import main                                # so that the stored models belong to this module
    main([int(s) for s in sys.argv[1:]])
