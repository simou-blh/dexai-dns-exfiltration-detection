"""Blind test of detector v9 on the owner's own traffic (docs/blind_test_protocol_v9.md). Run ONCE, after the raw
tables of v3, v5, v6, then v7, then v8 are committed. Every MALICIOUS unit is a false alarm.

Only counts are written, no name: blind_own_v9.csv and blind_own_v9_tunnels.csv.

    python -I scripts/run_isolated.py src.v9.own [--check-only]
"""
import sys

import numpy as np

from src.data.inspect_quality import OUT_DIR, ROOT
from src.experiments import blind_own
from src.experiments.blind_korving import check_frozen
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v7 import own as v7_own
from src.v8 import own as v8_own
from src.v9 import core
from src.v9.final import FinalV9

PROTOCOL = ROOT / "docs" / "blind_test_protocol_v9.md"
PATHS = {n: OUT_DIR / f"blind_own_{n}.csv" for n in ("v9", "v9_tunnels")}


def frozen():
    from src.experiments.blind_bubnov import BLOB_LINE
    return dict(BLOB_LINE.findall(PROTOCOL.read_text(encoding="utf-8").split("## 6.", 1)[1]))


def score(ev, det, nine):
    """The raw tables of v8 for the methods of v9, with REVIEW per 24 scored recorded hours."""
    rows, tunnels = v8_own.score(ev, det, nine)
    hours = np.unique(((ev["ts"] - float(ev["ts"].min())) // HOUR).astype(int))
    days = (len(hours) - len(baseline_hours(hours))) / 24
    return rows.assign(scored_days=days, review_per_day=rows["review"] / days), tunnels


def main(check_only):
    ids = frozen()
    if not ids or any(check_frozen(x) for x in (ids, v8_own.frozen(), v7_own.frozen(), blind_own.frozen_ids(blind_own.PROTOCOL.read_text(encoding="utf-8")))):
        raise SystemExit("v9 is not frozen, or a frozen file changed; stop")
    if any(p.exists() for p in PATHS.values()):
        raise SystemExit("already scored; the blind test is run once")
    first = [*(OUT_DIR / f"blind_own_{n}.csv" for n in blind_own.OUTPUTS), *v7_own.PATHS.values(), *v8_own.PATHS.values()]
    if not check_only and not all(v7_own.committed(p) for p in first):
        raise SystemExit("score v3, v5, v6, then v7, then v8 first and commit their raw tables")
    nine, det = FinalV9(), detectors()
    print("v9:", core.label(nine.rule), "- detectors reproduced exactly", flush=True)
    if not check_only:
        for (n, p), x in zip(PATHS.items(), score(blind_own.load(), det, nine)):
            x.to_csv(p, index=False)
        print("scored once; raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
