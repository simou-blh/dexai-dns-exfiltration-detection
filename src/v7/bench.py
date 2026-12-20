"""Every detector on every development network, for the selection and the outer test of v7 (docs/v7_plan.md).

A context is (venue n, training networks S, held-out network o). The venue gives the benign units
that are judged and its own baseline; whitelists, conformal limits and name models come from S.
"""
import json
from functools import lru_cache

import numpy as np
import pandas as pd

from src.data import build_v6_tables as v6t
from src.data.inspect_quality import OUT_DIR
from src.tunnel import layers as la
from src.v3.pipeline import NETS as V3_NETS
from src.v3.pipeline import TOOLS
from src.v6.core import RULES, Networks
from src.v6.select import NETS
from src.v7 import core
from src.v7.folds import NONE, fold_name, folds_tool, nets_without
from src.v7.score import key_name, read

N_BENIGN = 11
SETS = ("recorded", "slow tools", "tool bursts", "words, steady", "word bursts")
TRAIN_SETS = ("recorded", "tool bursts")                         # of the burst model; the word tunnels never train anything
HELD = (*TOOLS, NONE)


def without(*nets):
    return tuple(n for n in NETS if n not in nets)


def v3_fold(venue, held):
    """Network that v3 must not have seen: the venue, or the held-out one when v3 never saw the venue."""
    for n in (venue, held):
        if n in V3_NETS:
            return n
    return NONE


class Benign:
    """Units and windows of one network."""

    def __init__(self, net, data):
        k = [i for i in range(1, N_BENIGN + 1) if read(f"benign_{i}", "windows")["net"].iloc[0] == net]
        win = [read(f"benign_{i}", "windows").assign(stream=i) for i in k]
        keys = ["site", "src", "name", "hour"]
        u = pd.concat([data.site[s] for s in data.sites[net]], ignore_index=True)
        hours = {s: set(g["hour"]) for s, g in u[u["baseline"]].groupby("site")}
        w = pd.concat(win, ignore_index=True)
        extra = w[keys].drop_duplicates().merge(u[keys], how="left", indicator=True)
        extra = extra.loc[extra["_merge"] == "left_only", keys]        # v3 can judge a domain with under 5 queries of its own
        extra["baseline"] = [h in hours[s] for s, h in zip(extra["site"], extra["hour"])]
        self.extra = len(extra)
        u = pd.concat([u, extra], ignore_index=True)
        u[core.v6.STATS] = u[core.v6.STATS].fillna(0.0)
        self.units, self.pair = u, u.groupby(["site", "src", "name"]).ngroup().to_numpy()
        at = pd.MultiIndex.from_frame(u[keys])
        w["unit"] = at.get_indexer(pd.MultiIndex.from_frame(w[keys]))
        short = (w["length"] == 60).to_numpy()
        self.votes = pd.concat([read(f"benign_{i}", "votes") for i in k], ignore_index=True)
        self.layers = pd.concat([read(f"benign_{i}", "layers") for i in k], ignore_index=True)
        self.w60, self.long = w[short].reset_index(drop=True), w[~short].reset_index(drop=True)
        if len(self.w60) != len(self.votes) or len(self.long) != len(self.layers) or (w["unit"] < 0).any():
            raise RuntimeError("windows, scores and units do not match")
        self.scored = ~u["baseline"].to_numpy(bool)


class Tunnels:
    def __init__(self, part):
        name = f"tunnels_{part}"
        self.meta, self.units = read(name, "meta"), read(name, "units")
        self.meta["tool"] = self.meta["tool"].fillna(NONE)
        w = read(name, "windows")
        at = pd.MultiIndex.from_frame(self.units[["id", "hour"]])
        w["unit"] = at.get_indexer(pd.MultiIndex.from_frame(w[["id", "hour"]]))
        if (w["unit"] < 0).any():
            raise RuntimeError("a window has no unit")
        short = (w["length"] == 60).to_numpy()
        self.votes, self.layers = read(name, "votes").reset_index(drop=True), read(name, "layers").reset_index(drop=True)
        self.w60, self.long = w[short].reset_index(drop=True), w[~short].reset_index(drop=True)
        self.tool = self.units["id"].map(self.meta.set_index("id")["tool"]).to_numpy(object)
        self.fold = np.array([folds_tool(t) for t in self.tool], dtype=object)
        self.set = self.units["id"].map(self.meta.set_index("id")["set"]).to_numpy(object)


class Bench:
    def __init__(self, part):
        self.data = Networks(pd.read_parquet(v6t.folder() / "benign.parquet"))
        self.benign = {n: Benign(n, self.data) for n in NETS}
        self.tunnels = Tunnels(part)
        self.rules = json.loads((OUT_DIR / "v6_selection.json").read_text(encoding="utf-8"))
        self.v3_choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))
        self._score = lru_cache(maxsize=None)(self._fit_score)

    def column(self, layers, nets, tool, held):
        """Name layer of the models trained on `nets` without `tool`, in the configuration of the fold, or the nearest one."""
        want = self.v3_choice["final"] if NONE in (tool, held) else self.v3_choice["outer"][tool][held]
        for i in (want["name"], 0, 1, 2):
            k = key_name(nets, tool, i)
            if k in layers:
                return layers[k].to_numpy(float)
        return None

    def features(self, x, nets, tool, held, length):
        """Rows of the windows of this length, and their burst features; None when no name model may judge them."""
        col = self.column(x.layers, nets, tool, held) if nets else None
        rows = np.flatnonzero(x.long["length"] == length)
        return (rows, None) if col is None else (rows, core.burst_features(x.long.iloc[rows], col[rows]))

    def white(self, net, nets):
        return self.benign[net].units["name"].isin(self.data.whitelist(nets)).to_numpy() if nets else np.zeros(len(self.benign[net].units), bool)

    def _fit_score(self, kind, length, S, held, tool):
        """Score and conformal limits from the networks S. Each is scored by name models that never saw it."""
        held3, reference = held if held in V3_NETS else NONE, []
        for c in S:
            b, nets = self.benign[c], tuple(n for n in V3_NETS if n in S and n != c)
            rows, F = self.features(b, nets, tool, held3, length)
            if F is None and kind == "count":
                F = core.burst_features(b.long.iloc[rows], np.zeros(len(rows)))
            if F is not None:
                reference.append((c, rows, F))
        model = self._fit_model(reference, length, S, held3, tool) if kind == "logreg" else None
        score, parts = core.Score(kind, [(c, F) for c, _, F in reference], model), {}
        for c, rows, F in reference:
            b = self.benign[c]
            m = core.unit_max(b.long["unit"].to_numpy()[rows], score(F), len(b.units))
            m[self.white(c, tuple(n for n in S if n != c))] = -np.inf
            parts[c] = m[b.scored]
        return score, core.Conformal(parts)

    def _fit_model(self, reference, length, S, held3, tool):
        t = self.tunnels
        keep = np.isin(t.set[t.long["unit"]], TRAIN_SETS) & (t.fold[t.long["unit"]] != tool) & (t.long["length"] == length).to_numpy()
        X, g = [], []
        for x in sorted(set(t.fold[t.long["unit"]][keep]) - {NONE}):           # the names of a tool are scored without that tool
            rows = np.flatnonzero(keep & (t.fold[t.long["unit"]] == x))
            X.append(core.burst_features(t.long.iloc[rows], self.column(t.layers, tuple(n for n in V3_NETS if n in S), x, held3)[rows]))
            g += [x] * len(rows)
        n_pos = len(g)
        for c, rows, F in reference:
            F = F[self.benign[c].scored[self.benign[c].long["unit"].to_numpy()[rows]]]
            X.append(F)
            g += [c] * len(F)
        y = np.r_[np.ones(n_pos), np.zeros(len(g) - n_pos)]
        return la.fit_weighted(la.build_model({"family": "logreg", "C": 1.0}, 42), np.vstack(X), y, la.balanced_weights(g, y))

    def local_limit(self, score, b, rows, values, site):
        """99.5% of the baseline units of the site score at most this much."""
        m = core.unit_max(b.long["unit"].to_numpy()[rows], values, len(b.units))
        m = m[b.units["baseline"].to_numpy(bool) & (b.units["site"] == site).to_numpy()]
        return float(np.quantile(np.where(np.isneginf(m), values.min() if len(values) else 0.0, m), core.LOCAL_QUANTILE, method="higher"))

    def burst(self, conf, n, S, held, tool):
        """(levels, seen) of the burst layer for the benign units of n, and for the tunnel units of every site of n."""
        held3 = held if held in V3_NETS else NONE
        score, p = self._score(conf["score"], conf["length"], S, held, tool)
        nets = tuple(x for x in V3_NETS if x in S)
        b, t = self.benign[n], self.tunnels
        rows, F = self.features(b, nets, tool, held3, conf["length"])
        s = score(F)
        unit = b.long["unit"].to_numpy()[rows]
        m = core.unit_max(unit, s, len(b.units))
        limit = {x: self.local_limit(score, b, rows, s, x) if conf["local"] else -np.inf for x in self.data.sites[n]}
        low = b.units["site"].map(limit).to_numpy(float)
        benign = (np.where((m > low) & ~self.white(n, S), core.levels(p(m), conf["alpha"]), core.NO), np.isfinite(m))
        rows, F = self.features(t, nets, tool, held3, conf["length"])
        mine = t.fold[t.long["unit"].to_numpy()[rows]] == tool
        rows, F = rows[mine], F[mine]
        mt = core.unit_max(t.long["unit"].to_numpy()[rows], score(F), len(t.units))
        return benign, (np.where(mt > max(limit.values()), core.levels(p(mt), conf["alpha"]), core.NO), np.isfinite(mt))

    def v3(self, x, n, held, tool):
        f = fold_name(v3_fold(n, held), tool)
        v = core.unit_max(x.w60["unit"].to_numpy(), np.nan_to_num(x.votes[f].to_numpy(float)), len(x.units))
        return core.v3_levels(v), np.isfinite(v)

    def v6(self, n, S, held):
        """Levels on the benign units, and on the tunnel units: the lowest over the sites of the network."""
        rule = RULES[(self.rules["outer"][held] if held else self.rules["final"])["rule"]]
        b, t, white = self.benign[n], self.tunnels, self.data.whitelist(S)
        level, seen = np.zeros(len(b.units), int), np.zeros(len(b.units), bool)
        for s in self.data.sites[n]:
            k = (b.units["site"] == s).to_numpy()
            level[k], seen[k] = core.v6_levels(b.units[k], b.pair[k], self.data.level[s], rule, white)
        each = [core.v6_levels(t.units, t.units["id"], self.data.level[s], rule) for s in self.data.sites[n]]
        return (level, seen), (np.min([e[0] for e in each], axis=0), each[0][1])

    def run(self, n, S, held, confs, tools=HELD, v6_held="same"):
        """Raw counts of every method in venue n. held: the network that nothing may have seen ("" for none)."""
        b, t, rows_b, rows_t = self.benign[n], self.tunnels, [], []
        six_b, six_t = self.v6(n, S, held if v6_held == "same" else v6_held)
        for tool in tools:
            three_b, three_t = self.v3(b, n, held, tool), self.v3(t, n, held, tool)
            mine = t.fold == tool
            methods = {"v3": ([three_b], [three_t], "any"), "v6": ([six_b], [six_t], "any"), "v3+v6": ([three_b, six_b], [three_t, six_t], "any")}
            cache = {}
            for i, c in confs.items():
                k = tuple(c[x] for x in ("length", "score", "local", "alpha"))
                if k not in cache:
                    cache[k] = self.burst(c, n, S, held, tool)
                methods[i] = ([three_b, six_b, cache[k][0]], [three_t, six_t, cache[k][1]], c["combine"])
                if len(confs) == 1:
                    methods["burst layer"] = ([cache[k][0]], [cache[k][1]], "any")
                    methods["v3+v6+burst, any"] = (*methods[i][:2], "any")
            for m, (xb, xt, how) in methods.items():
                d = core.combine(np.column_stack([a for a, _ in xb]), np.column_stack([s for _, s in xb]), how)[b.scored]
                rows_b.append({"net": n, "held_tool": tool, "method": m, "units": len(d), "malicious": int((d == core.MALICIOUS).sum()), "review": int((d == core.REVIEW).sum())})
                d = core.combine(np.column_stack([a for a, _ in xt])[mine], np.column_stack([s for _, s in xt])[mine], how)
                ids = t.units["id"].to_numpy()[mine]
                x = t.meta[[folds_tool(v) == tool for v in t.meta["tool"]]]
                x = x.assign(malicious=x["id"].isin(ids[d == core.MALICIOUS]), review=x["id"].isin(ids[d != core.BENIGN]))
                x["review"] &= ~x["malicious"]
                g = x.groupby(["set", "tool", "cell"]).agg(tunnels=("id", "size"), malicious=("malicious", "sum"), review=("review", "sum")).reset_index()
                rows_t.append(g.assign(net=n, held_tool=tool, method=m))
        return pd.DataFrame(rows_b), pd.concat(rows_t, ignore_index=True)


def detection(t):
    """Share of tunnels called MALICIOUS per set: the mean of the tools, or of the kinds of word tunnel."""
    unit = np.where(t["set"].isin(["words, steady", "word bursts"]), t["cell"], t["tool"])
    g = t.assign(unit=unit).groupby(["net", "method", "set", "unit"])[["tunnels", "malicious", "review"]].sum().reset_index()
    g["malicious"] /= g["tunnels"]
    g["review"] /= g["tunnels"]
    return g.groupby(["net", "method", "set"])[["malicious", "review"]].mean().reset_index()
