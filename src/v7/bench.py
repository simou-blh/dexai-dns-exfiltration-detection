"""Every detector on every development network, for the selection and the outer test of v7 (docs/v7_plan.md).

A context is (venue n, training networks S, held-out network o). The venue gives the benign units
that are judged and its own baseline; whitelists and conformal limits come from S.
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
from src.v7.folds import NONE, fold_name, folds_tool
from src.v7.score import read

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
        self.votes = pd.concat([read(f"benign_{i}", "votes") for i in k], ignore_index=True)
        self.w60 = w[w["length"] == 60].reset_index(drop=True)
        r = pd.concat([read(f"benign_{i}", "rhythm") for i in k], ignore_index=True)
        self.burst = w[w["length"] == core.LENGTH].merge(r[[*keys, "gap_sd_6h"]], on=keys, how="left", validate="m:1")
        self.F, self.at = core.burst_features(self.burst), self.burst["unit"].to_numpy()
        if len(self.w60) != len(self.votes) or (w["unit"] < 0).any():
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
        self.votes, self.w60 = read(name, "votes").reset_index(drop=True), w[w["length"] == 60].reset_index(drop=True)
        r = read(name, "rhythm")[["id", "hour", "gap_sd_6h"]]
        self.burst = w[w["length"] == core.LENGTH].merge(r, on=["id", "hour"], how="left", validate="m:1")
        self.F, self.at = core.burst_features(self.burst), self.burst["unit"].to_numpy()
        self.tool = self.units["id"].map(self.meta.set_index("id")["tool"]).to_numpy(object)
        self.fold = np.array([folds_tool(t) for t in self.tool], dtype=object)
        self.set = self.units["id"].map(self.meta.set_index("id")["set"]).to_numpy(object)


class Bench:
    def __init__(self, part):
        self.data = Networks(pd.read_parquet(v6t.folder() / "benign.parquet"))
        self.benign = {n: Benign(n, self.data) for n in NETS}
        self.tunnels = Tunnels(part)                             # these are judged
        self.train = self.tunnels if part == "dev" else Tunnels("dev")       # only development tunnels may train
        self.rules = json.loads((OUT_DIR / "v6_selection.json").read_text(encoding="utf-8"))
        self.limits = lru_cache(maxsize=None)(self._fit)

    def white(self, net, nets):
        return self.benign[net].units["name"].isin(self.data.whitelist(nets)).to_numpy() if nets else np.zeros(len(self.benign[net].units), bool)

    def _fit(self, kind, S, tool):
        """Model (None for the plain count) and conformal limits, from the networks S without the tunnels of `tool`."""
        model, parts = None, {}
        if kind != "count":
            t = self.train
            group = t.fold[t.at]
            keep = np.isin(t.set[t.at], TRAIN_SETS) & (group != tool) & (group != NONE)
            X, g = [t.F[keep]], [group[keep]]
            for c in S:
                k = self.benign[c].scored[self.benign[c].at]
                X.append(self.benign[c].F[k])
                g.append(np.full(k.sum(), c, dtype=object))
            g, y = np.concatenate(g), np.r_[np.ones(keep.sum()), np.zeros(sum(map(len, g[1:])))]
            model = la.fit_weighted(la.build_model({"family": "logreg", "C": 1.0}, 42), np.vstack(X), y, la.balanced_weights(g, y))
        for c in S:
            b = self.benign[c]
            m = core.unit_max(b.at, core.score(b.F, model), len(b.units))
            m[self.white(c, tuple(n for n in S if n != c))] = -np.inf
            parts[c] = m[b.scored]
        return model, core.Conformal(parts)

    def local_limits(self, b, best):
        """Per site: the score that 99.5% of its own baseline units do not pass."""
        out = {}
        for site, g in b.units[b.units["baseline"].to_numpy(bool)].groupby("site"):
            m = best[g.index]
            out[site] = float(np.quantile(np.where(np.isneginf(m), -1e9, m), core.LOCAL_QUANTILE, method="higher"))
        return out

    def burst(self, conf, n, S, tool):
        """(levels, seen) of the burst layer: the benign units of n, and the tunnel units against every site of n."""
        model, p = self.limits(conf["score"], S, tool)
        b, t = self.benign[n], self.tunnels
        m, mt = (core.unit_max(x.at, core.score(x.F, model), len(x.units)) for x in (b, t))
        limit = self.local_limits(b, m) if conf["local"] else dict.fromkeys(self.data.sites[n], -np.inf)
        low = b.units["site"].map(limit).to_numpy(float)
        return ((np.where((m > low) & ~self.white(n, S), core.levels(p(m), conf["alpha"]), core.NO), np.isfinite(m)),
                (np.where(mt > max(limit.values()), core.levels(p(mt), conf["alpha"]), core.NO), np.isfinite(mt)))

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

    def run(self, n, S, held, confs, tools=HELD):
        """Raw counts of every method in venue n. held: the network that nothing may have seen ("" for none)."""
        b, t, rows_b, rows_t = self.benign[n], self.tunnels, [], []
        six_b, six_t = self.v6(n, S, held)
        for tool in tools:
            three_b, three_t = self.v3(b, n, held, tool), self.v3(t, n, held, tool)
            mine = t.fold == tool
            methods = {"v3": ([three_b], [three_t], "any"), "v6": ([six_b], [six_t], "any"), "v3+v6": ([three_b, six_b], [three_t, six_t], "any")}
            cache = {}
            for i, c in confs.items():
                k = (c["score"], c["local"], c["alpha"])
                if k not in cache:
                    cache[k] = self.burst(c, n, S, tool)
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
