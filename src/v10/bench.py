"""v3, v6, the structure layer and v10 on every development network (docs/v10_plan.md).

Units, v3 votes and v6 levels come from the bench of v7. The layer is fitted on the networks S without the tunnels
of the held-out tool; each of its limits comes from a network of S scored by a model that did not see it.
"""
from functools import lru_cache

import numpy as np
import pandas as pd

from src.tunnel import layers as la
from src.v7.bench import HELD, N_BENIGN, TRAIN_SETS, Bench, detection, v3_fold, without  # noqa: F401
from src.v7.folds import NONE, fold_name, folds_tool
from src.v7.score import read
from src.v8.encoded import column
from src.v10 import core

PER_TUNNEL = 50                                                  # windows of one tunnel in the training, at most


def windows(name):
    """Windows with at least 8 names: structure features, count of new names, and the share of encoded names per fold of v3."""
    x = read(name, "structure")
    w, e = read(name, "windows").loc[x.index], read(name, "encoded").loc[x.index]
    cols = [c for c in e if c.endswith("|0.5")]
    return w, x[core.STRUCTURE].assign(log_new=core.log_new(w["n_new"])), e[cols].div(w["n_unique"], axis=0)


class Bench10(Bench):
    def __init__(self, part, features):
        super().__init__(part)
        self.features, self.F, self.share, self.unit, self.names = features, {}, {}, {}, {}
        for n, b in self.benign.items():
            at, rows = pd.MultiIndex.from_frame(b.units[["site", "src", "name", "hour"]]), []
            for i in range(1, N_BENIGN + 1):
                if read(f"benign_{i}", "windows")["net"].iloc[0] == n:
                    w, x, e = windows(f"benign_{i}")
                    rows.append((x, e, pd.Series(at.get_indexer(pd.MultiIndex.from_frame(w[["site", "src", "name", "hour"]]))), w["n_unique"]))
            self._keep(n, *(pd.concat(x, ignore_index=True) for x in zip(*rows)))
        for who, t, p in (("tunnels", self.tunnels, part), ("train", self.train, "dev")):
            w, x, e = windows(f"tunnels_{p}")
            at = pd.MultiIndex.from_frame(t.units[["id", "hour"]])
            self._keep(who, x, e, pd.Series(at.get_indexer(pd.MultiIndex.from_frame(w[["id", "hour"]]))), w["n_unique"])
        t, u = self.train, self.unit["train"]
        few = pd.Series(t.units["id"].to_numpy()[u]).groupby(t.units["id"].to_numpy()[u]).cumcount().to_numpy() < PER_TUNNEL
        self.train_tool = np.where(few & np.isin(t.set[u], TRAIN_SETS), t.fold[u], NONE)
        self.model, self.limits = lru_cache(maxsize=None)(self._model), lru_cache(maxsize=None)(self._limits)

    def _keep(self, who, x, e, unit, names):
        if (unit < 0).any():
            raise RuntimeError("a window has no unit")
        self.F[who], self.share[who], self.unit[who], self.names[who] = x, e, unit.to_numpy(), names.to_numpy()

    def columns(self, encoded):
        return [f for f in self.features if encoded or f != "encoded"]

    def matrix(self, who, net, tool, encoded):
        """Features of every window. net, tool: what the name model of `encoded` must not have seen."""
        x = self.F[who]
        fold = net if who in ("tunnels", "train") else fold_name(net, tool)
        return x.assign(encoded=self.share[who][column(fold, 0.5)].to_numpy())[self.columns(encoded)].to_numpy(float)

    def _model(self, S, held, tool, encoded, kind, least):
        """The layer fitted on the networks S, without the tunnels of `tool`. held: the network whose name models are used."""
        k = (self.train_tool != tool) & (self.train_tool != NONE) & (self.names["train"] >= least)
        X, g = [self.matrix("train", v3_fold("", held), tool, encoded)[k]], [self.train_tool[k]]
        for c in S:
            m = self.names[c] >= least
            X.append(self.matrix(c, v3_fold(c, held), tool, encoded)[m])
            g.append(np.full(m.sum(), c, dtype=object))
        if not sum(map(len, X[1:])):
            return None                                          # no benign example: CIC alone has no window with 16 names
        g, y = np.concatenate(g), np.r_[np.ones(len(X[0])), np.zeros(sum(map(len, X[1:])))]
        return core.MODELS[kind]().fit(np.vstack(X), y, la.balanced_weights(g, y))

    def best(self, who, model, net, tool, encoded, least):
        """Highest score of every unit."""
        k = self.names[who] >= least
        size = len((self.tunnels if who == "tunnels" else self.benign[who]).units)
        if not k.any():
            return np.full(size, -np.inf)
        return core.unit_max(self.unit[who][k], model.score(self.matrix(who, net, tool, encoded)[k]), size)

    def _limits(self, S, held, tool, encoded, kind, least):
        """Network of S -> score of its scored units from a model that did not see it. Without such a model the limit is infinite: the layer stays silent."""
        out = {}
        for c in S:
            rest = tuple(n for n in S if n != c)
            model = self.model(rest, held, tool, encoded, kind, least)
            if model is None:
                out[c] = np.full(self.benign[c].scored.sum(), np.inf)
                continue
            m = self.best(c, model, v3_fold(c, held), tool, encoded, least)
            m[self.white(c, rest)] = -np.inf
            out[c] = m[self.benign[c].scored]
        return out

    def layer(self, conf, n, S, held, tool):
        """Levels of the benign units of n and of the tunnel units."""
        a = (held, tool, conf["encoded"], conf["model"], conf["names"])
        model, parts = self.model(S, *a), self.limits(S, *a)
        alert, doubt = core.limit(parts, conf["share"]), core.limit(parts, core.REVIEW_SHARE)
        net = v3_fold(n, held)
        b, t = (core.levels(self.best(who, model, net, tool, conf["encoded"], conf["names"]), alert, doubt) for who in (n, "tunnels"))
        return np.where(self.white(n, S), core.NO, b), t

    def run(self, n, S, held, confs, tools=HELD):
        """Raw counts in venue n. held: the network that nothing may have seen ("" for none; then the venue itself)."""
        b, t, rows_b, rows_t = self.benign[n], self.tunnels, [], []
        six_b, six_t = (x[0] for x in self.v6(n, S, held))
        ids, unit_id = np.unique(t.units["id"], return_inverse=True)
        days = len(b.units.loc[b.scored, ["src", "hour"]].drop_duplicates()) / 24
        for tool in tools:
            three_b, three_t = self.v3(b, n, held, tool)[0], self.v3(t, n, held, tool)[0]
            mine = np.isin(ids, t.meta.loc[[folds_tool(x) == tool for x in t.meta["tool"]], "id"])
            meta = t.meta.set_index("id").loc[ids[mine]].reset_index()
            old_b, old_t = np.maximum(three_b, six_b), np.maximum(three_t, six_t)
            result = {"v3": (three_b, three_t), "v6": (six_b, six_t), "v3+v6": (old_b, old_t)}
            for i, c in confs.items():
                new_b, new_t = self.layer(c, n, S, held, tool)
                result[i] = np.maximum(old_b, new_b), np.maximum(old_t, new_t)
                if len(confs) == 1:
                    result["structure layer"] = new_b, new_t
            for m, (lb, lt) in result.items():
                d = lb[b.scored]
                rows_b.append({"net": n, "held_tool": tool, "method": m, "units": len(d), "source_days": days,
                               "malicious": int((d == core.ALERT).sum()), "review": int((d == core.WEAK).sum())})
                high = np.zeros(len(ids), int)
                np.maximum.at(high, unit_id, lt)
                x = meta.assign(malicious=high[mine] == core.ALERT, review=high[mine] == core.WEAK)
                g = x.groupby(["set", "tool", "lab", "cell"], dropna=False).agg(tunnels=("id", "size"), malicious=("malicious", "sum"), review=("review", "sum")).reset_index()
                rows_t.append(g.assign(net=n, held_tool=tool, method=m))
        return pd.DataFrame(rows_b), pd.concat(rows_t, ignore_index=True)
