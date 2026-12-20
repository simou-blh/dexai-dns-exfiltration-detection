"""INFORMATION ONLY, after the verdict of v10: what the features that failed the checks would have done, and where the
false alarms of v10 come from. Development tunnels; no detector uses this and nothing is selected from it.

Writes results/tables/v10_diagnostic.csv and v10_diagnostic_alarms.csv.   Run:  python -m src.v10.diagnostic
"""
import json

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.v6.select import NETS
from src.v7.folds import NONE
from src.v10 import core
from src.v10.bench import Bench10, detection, without
from src.v10.select import SELECTION
from src.v10.summary import TARGETS, tools

WILDCARD = 100_000                                               # hours of the wildcard test of GraphTunnel start here


def alarms(bench, conf_of):
    rows = []
    for n in NETS:
        b = bench.benign[n]
        new, _ = bench.layer(conf_of[n], n, without(n), n, NONE)
        old = core.unit_max(b.w60["unit"].to_numpy(), b.votes[f"{n if n != 'GraphTunnel' else NONE}|{NONE}"].to_numpy(float), len(b.units)) >= 3
        added = (new == core.ALERT) & b.scored & ~old & (bench.v6(n, without(n), n)[0][0] != core.ALERT)
        late = b.units["hour"].to_numpy() >= WILDCARD
        rows.append({"net": n, "added": int(added.sum()), "added_in_wildcard_test": int((added & late).sum()), "domains": b.units.loc[added, "name"].nunique()})
    return pd.DataFrame(rows)


def main():
    s = json.loads(SELECTION.read_text(encoding="utf-8"))
    a = alarms(Bench10("dev", s["features"]), {n: core.CONFIGS[s["outer"][n][NONE]["config"]] for n in NETS})
    a.to_csv(OUT_DIR / "v10_diagnostic_alarms.csv", index=False)
    print(a.to_string())
    bench, B, T = Bench10("dev", core.FEATURES), [], []
    confs = {i: c for i, c in enumerate(core.CONFIGS) if c["names"] == 8}
    for n in NETS:
        b, t = bench.run(n, without(n), n, confs)
        B.append(b)
        T.append(t)
        bench.model.cache_clear()
        bench.limits.cache_clear()
        print(n, flush=True)
    B, T = pd.concat(B), pd.concat(T)
    f = B[B["held_tool"] == NONE].assign(fpr=lambda x: x["malicious"] / x["units"]).pivot(index="method", columns="net", values="fpr").add_prefix("fpr_")
    d = detection(T).groupby(["method", "net"])["malicious"].mean().unstack("net").add_prefix("detected_")
    k = tools(T).groupby(["method", "tool"])["malicious"].mean().unstack("tool")[list(TARGETS)]
    x = f.join(d).assign(detected_mean=d.mean(axis=1)).join(k)
    x.insert(0, "label", [core.label(core.CONFIGS[m]) if isinstance(m, int) else m for m in x.index])
    x.round(5).to_csv(OUT_DIR / "v10_diagnostic.csv", index=False)
    print(x.round(4).to_string())


if __name__ == "__main__":
    main()
