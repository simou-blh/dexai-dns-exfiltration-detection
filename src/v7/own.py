"""Blind test of detector v7 on the owner's own traffic (docs/blind_test_protocol_own_v7.md). Run ONCE, after
v3, v5 and v6 have been scored and their raw tables committed. Every MALICIOUS unit is a false alarm.

Only counts are written, no name: blind_own_v7.csv and blind_own_v7_tunnels.csv.

    python -I scripts/run_isolated.py src.v7.own [--check-only]
"""
import subprocess
import sys

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT
from src.experiments import blind_own
from src.experiments.blind_korving import check_frozen
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v7 import bursts, core
from src.v7.final import FinalV7

PROTOCOL = ROOT / "docs" / "blind_test_protocol_own_v7.md"
PATHS = {n: OUT_DIR / f"blind_own_{n}.csv" for n in ("v7", "v7_tunnels")}


def frozen():
    from src.experiments.blind_bubnov import BLOB_LINE
    return dict(BLOB_LINE.findall(PROTOCOL.read_text(encoding="utf-8").split("## 5.", 1)[1]))


def injected(ev):
    """The steady tunnels of the main protocol and the bursts of the amendment, placed in the recorded hours after the baseline."""
    t0, steady = float(ev["ts"].min()), blind_own.injected(ev)
    hours = np.unique(((ev["ts"] - t0) // HOUR).astype(int))
    free, events, cells = hours[len(baseline_hours(hours)):], [], []
    for cell, j, t, sub in bursts.word_bursts(bursts.OWN_SEED):
        h = (t // HOUR).astype(int)
        events.append(pd.DataFrame({"ts": t0 + free[h] * HOUR + t % HOUR, "name": [f"{s}.b{j}.test" if s else f"b{j}.test" for s in sub], "src": 0, "id": 10_000 + j}))
        cells.append({"id": 10_000 + j, "kind": f"burst of {cell['minutes']} min, {cell['per_day']} a day", "rate": f"{cell['rate']} per min"})
    return pd.concat([steady[0], *events], ignore_index=True), pd.concat([steady[1], pd.DataFrame(cells)], ignore_index=True)


def score(ev, det, seven):
    """Raw tables for events (ts, src, name) of one network. The tunnels are judged with the levels of its baseline."""
    t0 = float(ev["ts"].min())
    base = baseline_hours(np.unique(((ev["ts"] - t0) // HOUR).astype(int)))
    u, L, seen, level, limit = seven.levels(ev, t0, det, baseline=base)
    scored = ~u["hour"].isin(base).to_numpy()
    rows = [{"method": m, "units": int(scored.sum()), "malicious": int((d[scored] == core.MALICIOUS).sum()), "review": int((d[scored] == core.REVIEW).sum()),
             "domains_alerted": u.loc[scored & (d == core.MALICIOUS), "name"].nunique()} for m, d in seven.decide(L, seen).items()]
    t, cells = injected(ev)
    t = t.sort_values("ts", kind="stable").reset_index(drop=True)
    number = pd.Index(pd.unique(t["id"]))                        # every tunnel has a client of its own; the detectors never see this number
    x, L, seen, _, _ = seven.levels(t.assign(src=t["id"]), t0, det, level, limit)
    ids, out = number[x["src"]].to_numpy(), []
    for m, d in seven.decide(L, seen).items():
        hit, doubt = cells["id"].isin(ids[d == core.MALICIOUS]), cells["id"].isin(ids[d != core.BENIGN])
        c = cells.assign(malicious=hit, review=doubt & ~hit)
        out.append(c.groupby(["kind", "rate"]).agg(tunnels=("id", "size"), malicious=("malicious", "sum"), review=("review", "sum")).reset_index().assign(method=m))
    return pd.DataFrame(rows), pd.concat(out, ignore_index=True)


def committed(path):
    def git(*a):
        return subprocess.run(["git", *a, str(path)], cwd=ROOT, capture_output=True).returncode == 0
    return git("ls-files", "--error-unmatch") and git("diff", "--quiet", "HEAD", "--")


def main(check_only):
    ids = frozen()
    if not ids or check_frozen(ids) or check_frozen(blind_own.frozen_ids(blind_own.PROTOCOL.read_text(encoding="utf-8"))):
        raise SystemExit("v7 is not frozen, or a frozen file changed; stop")
    if any(p.exists() for p in PATHS.values()):
        raise SystemExit("already scored; the blind test is run once")
    if not check_only and not all(committed(OUT_DIR / f"blind_own_{n}.csv") for n in blind_own.OUTPUTS):
        raise SystemExit("score v3, v5 and v6 first and commit their raw tables")
    seven = FinalV7()
    seven.check()
    det = detectors()
    print("detectors reproduced exactly", flush=True)
    if not check_only:
        for (n, p), x in zip(PATHS.items(), score(blind_own.load(), det, seven)):
            x.to_csv(p, index=False)
        print("scored once; raw tables written")


if __name__ == "__main__":
    main("--check-only" in sys.argv[1:])
