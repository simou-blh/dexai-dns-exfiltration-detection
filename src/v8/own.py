"""Blind test of detector v8 on the owner's own traffic (docs/blind_test_protocol_v8.md). Run ONCE, after the raw
tables of v3, v5, v6 and then of v7 are committed. Every MALICIOUS unit is a false alarm.

Only counts are written, no name: blind_own_v8.csv and blind_own_v8_tunnels.csv.

    python -I scripts/run_isolated.py src.v8.own [--check-only]
"""
import sys

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT
from src.experiments import blind_own
from src.experiments.blind_korving import check_frozen
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v7 import own as v7_own
from src.v8 import core
from src.v8.final import FinalV8

PROTOCOL = ROOT / "docs" / "blind_test_protocol_v8.md"
PATHS = {n: OUT_DIR / f"blind_own_{n}.csv" for n in ("v8", "v8_tunnels")}


def frozen():
    from src.experiments.blind_bubnov import BLOB_LINE
    return dict(BLOB_LINE.findall(PROTOCOL.read_text(encoding="utf-8").split("## 6.", 1)[1]))


def score(ev, det, eight):
    """Raw tables for events (ts, src, name) of one network. A tunnel is judged with the limit of the source with the highest one."""
    t0 = float(ev["ts"].min())
    base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
    u, L, level, limit = eight.levels(ev, t0, det, baseline=base)
    scored = ~u["hour"].isin(base).to_numpy()
    rows = [{"method": m, "units": int(scored.sum()), "malicious": int((d[scored] == core.MALICIOUS).sum()), "review": int((d[scored] == core.REVIEW).sum()),
             "domains_alerted": u.loc[scored & (d == core.MALICIOUS), "name"].nunique()} for m, d in eight.decide(L).items()]
    t, cells = v7_own.injected(ev)
    t = t.sort_values("ts", kind="stable").reset_index(drop=True)
    number = pd.Index(pd.unique(t["id"]))                        # every tunnel has a client of its own; the detectors never see this number
    x, L, _, _ = eight.levels(t.assign(src=t["id"]), t0, det, level, float(limit.max()) if len(limit) else -1.0)
    ids, out = number[x["src"]].to_numpy(), []
    for m, d in eight.decide(L).items():
        hit, doubt = cells["id"].isin(ids[d == core.MALICIOUS]), cells["id"].isin(ids[d != core.BENIGN])
        c = cells.assign(malicious=hit, review=doubt & ~hit)
        out.append(c.groupby(["kind", "rate"]).agg(tunnels=("id", "size"), malicious=("malicious", "sum"), review=("review", "sum")).reset_index().assign(method=m))
    return pd.DataFrame(rows), pd.concat(out, ignore_index=True)


def main(check_only):
    ids = frozen()
    if not ids or any(check_frozen(x) for x in (ids, v7_own.frozen(), blind_own.frozen_ids(blind_own.PROTOCOL.read_text(encoding="utf-8")))):
        raise SystemExit("v8 is not frozen, or a frozen file changed; stop")
    if any(p.exists() for p in PATHS.values()):
        raise SystemExit("already scored; the blind test is run once")
    first = [*(OUT_DIR / f"blind_own_{n}.csv" for n in blind_own.OUTPUTS), *v7_own.PATHS.values()]
    if not check_only and not all(v7_own.committed(p) for p in first):
        raise SystemExit("score v3, v5, v6 and then v7 first and commit their raw tables")
    eight, det = FinalV8(), detectors()
    print("v8:", core.label(eight.config), "- detectors reproduced exactly", flush=True)
    if not check_only:
        for (n, p), x in zip(PATHS.items(), score(blind_own.load(), det, eight)):
            x.to_csv(p, index=False)
        print("scored once; raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
