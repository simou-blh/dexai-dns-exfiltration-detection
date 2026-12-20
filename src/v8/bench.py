"""v3, v6, the burst layer and v8 on every development network (docs/v8_plan.md). Nothing is fitted here.

Units, v3 votes and v6 levels come from the bench of v7. A tunnel is judged as if it ran on each source
of the network in turn, because each has its own limit; its detection is the share of these sources.
"""
import numpy as np
import pandas as pd

from src.v7.bench import HELD, N_BENIGN, Bench, detection, v3_fold, without  # noqa: F401
from src.v7.folds import NONE, fold_name, folds_tool
from src.v7.score import read
from src.v8 import core
from src.v8.encoded import column

NEW = ("burst layer", "v8")


class Bench8(Bench):
    def __init__(self, part):
        super().__init__(part)
        self.long, self.best = {}, {}
        for n, b in self.benign.items():
            rows = []
            at = pd.MultiIndex.from_frame(b.units[["site", "src", "name", "hour"]])
            for i in range(1, N_BENIGN + 1):
                w = read(f"benign_{i}", "windows")
                if w["net"].iloc[0] == n:
                    e = read(f"benign_{i}", "encoded")
                    w = w.loc[e.index]
                    rows.append(e.assign(unit=at.get_indexer(pd.MultiIndex.from_frame(w[["site", "src", "name", "hour"]])), length=w["length"], n_new=w["n_new"]))
            self.long[n] = pd.concat(rows, ignore_index=True)
        e, w = read(f"tunnels_{part}", "encoded"), read(f"tunnels_{part}", "windows")
        w = w.loc[e.index]
        at = pd.MultiIndex.from_frame(self.tunnels.units[["id", "hour"]])
        self.long["tunnels"] = e.assign(unit=at.get_indexer(pd.MultiIndex.from_frame(w[["id", "hour"]])), length=w["length"], n_new=w["n_new"])
        if any((x["unit"] < 0).any() for x in self.long.values()):
            raise RuntimeError("a window has no unit")

    def count(self, who, fold, v):
        """Highest count of every unit for one variant (cutoff, length, only new names)."""
        if (who, fold, v) not in self.best:
            x, size = self.long[who], len((self.tunnels if who == "tunnels" else self.benign[who]).units)
            k = (x["length"] == v[1]).to_numpy()
            self.best[who, fold, v] = core.unit_count(x["unit"].to_numpy()[k], core.count(x[column(fold, v[0])].to_numpy()[k], x["n_new"].to_numpy()[k], v[2]), size)
        return self.best[who, fold, v]

    def run(self, n, S, held, confs, tools=HELD):
        """Raw counts in venue n. held: the network that nothing may have seen ("" for none)."""
        b, t, rows_b, rows_t = self.benign[n], self.tunnels, [], []
        six_b, six_t = (x[0] for x in self.v6(n, S, held))
        white, net, src = self.white(n, S), v3_fold(n, held), b.units["src"].to_numpy()
        sources = np.unique(src[b.scored])
        ids, unit_id = np.unique(t.units["id"], return_inverse=True)

        def caught(level):                                       # per tunnel: is one of its units at this level or above
            return np.bincount(unit_id, weights=level, minlength=len(ids)) > 0

        for tool in tools:
            three_b, three_t = self.v3(b, n, held, tool)[0], self.v3(t, n, held, tool)[0]
            mine = pd.Series(np.isin(ids, t.meta.loc[[folds_tool(x) == tool for x in t.meta["tool"]], "id"]), index=ids)
            meta = t.meta.set_index("id").loc[ids[mine.to_numpy()]]
            old_b, old_t = np.maximum(three_b, six_b), np.maximum(three_t, six_t)
            result = {"v3": (core.decide(three_b), *(caught(three_t >= x) for x in (core.ALERT, core.WEAK))),
                      "v6": (core.decide(six_b), *(caught(six_t >= x) for x in (core.ALERT, core.WEAK))),
                      "v3+v6": (core.decide(old_b), *(caught(old_t >= x) for x in (core.ALERT, core.WEAK)))}
            for i, c in confs.items():
                v = core.variant(c)
                best, tun = self.count(n, fold_name(net, tool), v), self.count("tunnels", net, v)
                limit = core.source_limits(src, b.units["baseline"], best, c["quantile"])
                level = np.where(white, core.NO, core.levels(best, pd.Series(src).map(limit).fillna(-1).to_numpy(), c["floor"]))
                top = np.zeros(len(ids))
                np.maximum.at(top, unit_id, tun)
                own = limit.reindex(sources).fillna(-1).to_numpy()
                alert = np.mean([core.levels(top, x, c["floor"]) == core.ALERT for x in own], axis=0)
                doubt = (top >= c["floor"]).astype(float)
                o_alert, o_doubt = result["v3+v6"][1:]
                result[i] = (core.decide(old_b, level), np.maximum(o_alert, alert), np.maximum(o_doubt, doubt))
                if len(confs) == 1:
                    result["burst layer"] = (core.decide(level), alert, doubt)
            for m, (d, alert, doubt) in result.items():
                d = d[b.scored]
                rows_b.append({"net": n, "held_tool": tool, "method": m, "units": len(d), "malicious": int((d == core.MALICIOUS).sum()), "review": int((d == core.REVIEW).sum())})
                a, q = (np.asarray(x, float)[mine.to_numpy()] for x in (alert, doubt))
                x = meta.reset_index().assign(malicious=a, review=q - a)
                g = x.groupby(["set", "tool", "cell"]).agg(tunnels=("id", "size"), malicious=("malicious", "sum"), review=("review", "sum")).reset_index()
                rows_t.append(g.assign(net=n, held_tool=tool, method=m))
        return pd.DataFrame(rows_b), pd.concat(rows_t, ignore_index=True)
