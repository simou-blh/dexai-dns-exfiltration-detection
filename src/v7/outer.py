"""Outer test of detector v7: one network and one tool held out (docs/v7_plan.md, section 6). Development, not blind.

Runs ONCE, with v7_selection.json committed and unchanged, on tunnels with new seeds. Raw counts in
results/tables/v7_outer_benign.csv and v7_outer_tunnels.csv; nothing is interpreted here.

Run from the project root:  python -m src.v7.outer
"""
import json

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_outer import require_committed
from src.v6.select import NETS
from src.v7 import core
from src.v7.bench import HELD, Bench, without
from src.v7.select import SELECTION


def main():
    require_committed(SELECTION)
    paths = [OUT_DIR / f"v7_outer_{n}.csv" for n in ("benign", "tunnels")]
    if any(p.exists() for p in paths):
        raise SystemExit("the outer test has already been run; it is run once")
    outer, bench, rows = json.loads(SELECTION.read_text(encoding="utf-8"))["outer"], Bench("outer"), []
    for o in NETS:
        for tool in HELD:
            rows.append(bench.run(o, without(o), o, {"v7": core.CONFIGS[outer[o][tool]["config"]]}, tools=(tool,)))
        print(o, flush=True)
    for x, p in zip(zip(*rows), paths):
        pd.concat(x, ignore_index=True).to_csv(p, index=False)
        print("written", p.name)


if __name__ == "__main__":
    main()
