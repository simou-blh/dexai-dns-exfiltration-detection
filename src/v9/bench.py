"""v3, v6, the burst layer and v9 on every development network (docs/v9_plan.md). Nothing is fitted here.

Units, v3 votes, v6 levels and counts of encoded names come from the benches of v7 and v8. A tunnel is judged
as if it ran on each source of the network in turn; its detection is the share of these sources.
"""
import numpy as np
import pandas as pd

from src.v7.bench import HELD, N_BENIGN, SETS, detection, v3_fold, without  # noqa: F401
from src.v7.folds import fold_name, folds_tool
from src.v7.score import read
from src.v8 import core as v8
from src.v8.bench import Bench8
from src.v8.encoded import column
from src.v9 import core

ONE = "one tool burst"                                           # the tool bursts judged at their first burst only
ALL_SETS = (*SETS, ONE)


class Bench9(Bench8):
    def __init__(self, part):
        super().__init__(part)
        start = {n: [] for n in self.benign}
        for i in range(1, N_BENIGN + 1):                         # the order in which Bench8 reads them
            w = read(f"benign_{i}", "windows")
            start[w["net"].iloc[0]].append(w.loc[w["length"] > 60, "start"])
        w = read(f"tunnels_{part}", "windows")
        start["tunnels"] = [w.loc[w["length"] > 60, "start"]]
        self.rows = {}
        for who, x in self.long.items():
            t = pd.concat(start[who], ignore_index=True).to_numpy(float)
            group = (self.tunnels.units["id"].to_numpy() if who == "tunnels" else self.benign[who].pair)[x["unit"].to_numpy()]
            k = np.flatnonzero((x["length"] == core.LENGTH).to_numpy())
            window = np.rint(t[k] * 3600 / core.LENGTH).astype(np.int64)
            if len(t) != len(x) or np.abs(window * core.LENGTH / 3600 - t[k]).max() > 1e-6:
                raise RuntimeError("windows and counts do not match")
            o = np.lexsort((window, group[k]))
            self.rows[who] = {"at": k[o], "unit": x["unit"].to_numpy()[k[o]], "group": group[k[o]], "window": window[o]}
        u = self.tunnels.units
        self.first = (u["hour"] == u.groupby("id")["hour"].transform("min")).to_numpy()

    def bursts(self, who, fold, conf, limit):
        """Burst number of every unit. limit: one value, or one per unit."""
        r, x = self.rows[who], self.long[who]
        n = v8.count(x[column(fold, conf["cutoff"])].to_numpy()[r["at"]], x["n_new"].to_numpy()[r["at"]], conf["new"])
        hit = core.is_burst(n, limit[r["unit"]] if np.ndim(limit) else limit, conf["floor"])
        return core.unit_bursts(r["unit"], r["group"], r["window"], hit, len((self.tunnels if who == "tunnels" else self.benign[who]).units))

    def own(self, n, fold, conf):
        """Source -> its own limit; empty when the candidate has none."""
        b = self.benign[n].units
        return v8.source_limits(b["src"].to_numpy(), b["baseline"], self.count(n, fold, core.variant(conf)), core.OWN) if conf["own"] else pd.Series(dtype=float)

    def run(self, n, S, held, confs, tools=HELD):
        """Raw counts in venue n. held: the network that nothing may have seen ("" for none)."""
        b, t, rows_b, rows_t = self.benign[n], self.tunnels, [], []
        six_b, six_t = (x[0] for x in self.v6(n, S, held))
        white, net, src = self.white(n, S), v3_fold(n, held), b.units["src"].to_numpy()
        sources = np.unique(src[b.scored])
        days = len(b.units.loc[b.scored, ["src", "hour"]].drop_duplicates()) / 24
        ids, unit_id = np.unique(t.units["id"], return_inverse=True)

        def caught(level):
            """Per tunnel: (alert, alert or review), over all its units and at the first burst."""
            return np.array([[np.bincount(unit_id, weights=(level >= x) & k, minlength=len(ids)) > 0 for x in (core.ALERT, core.WEAK)]
                             for k in (np.ones(len(level), bool), self.first)], float)

        for tool in tools:
            three_b, three_t = self.v3(b, n, held, tool)[0], self.v3(t, n, held, tool)[0]
            mine = np.isin(ids, t.meta.loc[[folds_tool(x) == tool for x in t.meta["tool"]], "id"])
            meta = t.meta.set_index("id").loc[ids[mine]].reset_index()
            old_b, old_t = np.maximum(three_b, six_b), np.maximum(three_t, six_t)
            result = {"v3": (core.decide(three_b), caught(three_t)), "v6": (core.decide(six_b), caught(six_t)), "v3+v6": (core.decide(old_b), caught(old_t))}
            for i, c in confs.items():
                limit = self.own(n, fold_name(net, tool), c)
                level = np.where(white, core.NO, core.levels(self.bursts(n, fold_name(net, tool), c, pd.Series(src).map(limit).fillna(-1).to_numpy(float))))
                value, weight = np.unique(limit.reindex(sources).fillna(-1).to_numpy(float), return_counts=True)
                value, inv = np.unique(np.where(value < c["floor"], -1, value), return_inverse=True)      # a limit under the floor changes nothing
                each = [core.levels(self.bursts("tunnels", net, c, x)) for x in value]
                share = np.bincount(inv, weights=weight) / weight.sum()
                result[i] = (core.decide(old_b, level), sum(w * caught(np.maximum(old_t, e)) for w, e in zip(share, each)))
                if len(confs) == 1:
                    result["burst layer"] = (core.decide(level), sum(w * caught(e) for w, e in zip(share, each)))
            for m, (d, hit) in result.items():
                d = d[b.scored]
                rows_b.append({"net": n, "held_tool": tool, "method": m, "units": len(d), "source_days": days,
                               "malicious": int((d == core.MALICIOUS).sum()), "review": int((d == core.REVIEW).sum())})
                parts = []
                for k, (alert, flagged) in enumerate(hit):
                    x = meta.assign(malicious=alert[mine], review=(flagged - alert)[mine])
                    parts.append(x if k == 0 else x[x["set"] == "tool bursts"].assign(set=ONE))
                g = pd.concat(parts).groupby(["set", "tool", "cell"]).agg(tunnels=("id", "size"), malicious=("malicious", "sum"), review=("review", "sum")).reset_index()
                rows_t.append(g.assign(net=n, held_tool=tool, method=m))
        return pd.DataFrame(rows_b), pd.concat(rows_t, ignore_index=True)
