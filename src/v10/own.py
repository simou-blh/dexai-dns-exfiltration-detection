"""Blind test of detector v10 on the owner's own traffic (docs/blind_test_protocol_v10.md). Run ONCE, after the raw
tables of v3, v5, v6, then v7, v8 and v9 are committed. Every MALICIOUS unit is a false alarm.

Only counts are written, no name: blind_own_v10.csv and blind_own_v10_tunnels.csv.

    python -I scripts/run_isolated.py src.v10.own [--check-only]
"""
import sys

from src.data.inspect_quality import OUT_DIR, ROOT
from src.experiments import blind_own
from src.experiments.blind_korving import check_frozen
from src.live.engine import detectors
from src.v7 import own as v7_own
from src.v8 import own as v8_own
from src.v9 import own as v9_own
from src.v10.final import FinalV10

PROTOCOL = ROOT / "docs" / "blind_test_protocol_v10.md"
PATHS = {n: OUT_DIR / f"blind_own_{n}.csv" for n in ("v10", "v10_tunnels")}


def frozen():
    from src.experiments.blind_bubnov import BLOB_LINE
    return dict(BLOB_LINE.findall(PROTOCOL.read_text(encoding="utf-8").split("## 6.", 1)[1]))


def main(check_only):
    ids = frozen()
    old = (v9_own.frozen(), v8_own.frozen(), v7_own.frozen(), blind_own.frozen_ids(blind_own.PROTOCOL.read_text(encoding="utf-8")))
    if not ids or any(check_frozen(x) for x in (ids, *old)):
        raise SystemExit("v10 is not frozen, or a frozen file changed; stop")
    if any(p.exists() for p in PATHS.values()):
        raise SystemExit("already scored; the blind test is run once")
    first = [*(OUT_DIR / f"blind_own_{n}.csv" for n in blind_own.OUTPUTS), *v7_own.PATHS.values(), *v8_own.PATHS.values(), *v9_own.PATHS.values()]
    if not check_only and not all(v7_own.committed(p) for p in first):
        raise SystemExit("score v3, v5, v6, then v7, v8 and v9 first and commit their raw tables")
    ten, det = FinalV10(), detectors()
    print("v10: the final layer and the detectors are reproduced exactly", flush=True)
    if not check_only:
        for (n, p), x in zip(PATHS.items(), v9_own.score(blind_own.load(), det, ten)):
            x.to_csv(p, index=False)
        print("scored once; raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
