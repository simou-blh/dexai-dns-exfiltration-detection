"""Outer test of detector v8: one network and one tool held out (docs/v8_plan.md, section 7). Development, not blind.

Runs ONCE, with v8_selection.json committed and unchanged, on tunnels with new seeds. Raw counts in
results/tables/v8_outer_benign.csv and v8_outer_tunnels.csv; nothing is interpreted here.

Run from the project root:  python -m src.v8.outer
"""
import json

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_outer import require_committed
from src.v6.select import NETS
from src.v8 import core
from src.v8.bench import HELD, Bench8, without
from src.v8.encoded import OUTER
from src.v8.select import SELECTION


def main():
    require_committed(SELECTION)
    paths = [OUT_DIR / f"v8_outer_{n}.csv" for n in ("benign", "tunnels")]
    if any(p.exists() for p in paths):
        raise SystemExit("the outer test has already been run; it is run once")
    outer, bench, rows = json.loads(SELECTION.read_text(encoding="utf-8"))["outer"], Bench8(OUTER), []
    for o in NETS:
        for tool in HELD:
            b, t = bench.run(o, without(o), o, {0: core.CONFIGS[outer[o][tool]["config"]]}, tools=(tool,))
            rows.append([x.assign(method=x["method"].replace({0: "v8"})) for x in (b, t)])
        print(o, flush=True)
    for x, p in zip(zip(*rows), paths):
        pd.concat(x, ignore_index=True).to_csv(p, index=False)
        print("written", p.name)


if __name__ == "__main__":
    main()
