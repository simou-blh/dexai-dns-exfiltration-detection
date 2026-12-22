"""Combined held-out C1/C3 on the development networks for v11 vs v13 (docs/v13_dev_pass_conditions.md).

For each extracted dev network, score the full stream (v6 keeps its first-day baseline) and report the combined
MALICIOUS false-alarm rate and max REVIEW per source per day on the LATER-half hours only (held out from the
query-type calibration). Original names are used (so v13's raw-name scope sees routable UFU names). One network
at a time; a network that cannot be processed is reported as NOT TESTED.

    python -I scripts/run_isolated.py src.experiments.score_v13_devnets [net ...]
"""
import sys
import traceback

import numpy as np
import pandas as pd

from src.data.build_dev_names import dev_dir
from src.data.inspect_quality import OUT_DIR
from src.live.engine import detectors
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v8 import core
from src.v11.final import FinalV11
from src.v13.final import FinalV13

DAYSEC = 24 * HOUR


def rev_per_src_day(u, dec, mask, t0):
    rv = mask & (dec == core.REVIEW)
    if not rv.any():
        return 0
    day = ((u["hour"].to_numpy() * HOUR + t0) // DAYSEC).astype(int)
    return int(pd.DataFrame({"s": u["src"].to_numpy()[rv], "d": day[rv]}).groupby(["s", "d"]).size().max())


def score_net(net, fv11, fv13, det):
    import pyarrow.compute as pc
    import pyarrow.dataset as ds
    ben = ds.dataset(dev_dir() / f"{net}.parquet").to_table(
        columns=["ts", "src", "name", "qtype", "site"], filter=(pc.field("tool") == "benign")).to_pandas()
    rows = []
    for site, g in ben.groupby("site"):
        ev = g[["ts", "src", "name", "qtype"]].sort_values("ts", kind="stable").reset_index(drop=True)
        if len(ev) < 10:
            continue
        t0 = float(ev["ts"].min())
        hrs = np.unique(((ev["ts"] - t0) // HOUR).astype(int))
        base = baseline_hours(hrs)
        u, L11, _, _ = fv11.levels(ev, t0, det, which="main", baseline=base)
        _, L13, _, _ = fv13.levels(ev, t0, det, which="main", baseline=base)
        scored = ~u["hour"].isin(base).to_numpy()
        later = scored & (u["hour"].to_numpy() >= (np.median(hrs[len(base):]) if len(hrs) > len(base) else 0))
        for tag, L, fvd, key in [("v11", L11, fv11, "v11"), ("v13", L13, fv13, "v13")]:
            dec = fvd.decide(L)[key]
            rows.append({"net": net, "site": site, "detector": tag, "heldout_units": int(later.sum()),
                         "malicious": int((dec[later] == core.MALICIOUS).sum()),
                         "mal_rate%": round(100 * float((dec[later] == core.MALICIOUS).mean()) if later.any() else 0.0, 4),
                         "max_review_per_src_day": rev_per_src_day(u, dec, later, t0)})
        del u, L11, L13
    del ben
    return rows


def main(nets):
    fv11, fv13, det = FinalV11(), FinalV13(), detectors()
    print(f"v13 floor={fv13.floor}; scoring dev nets {nets}", flush=True)
    out = []
    for net in nets:
        try:
            r = score_net(net, fv11, fv13, det)
            out += r
            print(pd.DataFrame(r).to_string(index=False), flush=True)
        except Exception as e:
            out.append({"net": net, "site": "", "detector": "NOT TESTED", "heldout_units": 0, "malicious": 0, "mal_rate%": float("nan"), "max_review_per_src_day": 0})
            print(f"{net}: NOT TESTED -- {e}", flush=True)
            traceback.print_exc()
    pd.DataFrame(out).to_csv(OUT_DIR / "v13_devnet_fp.csv", index=False)
    print("\n== combined held-out C1/C3 on dev networks ==\n", pd.DataFrame(out).to_string(index=False), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:] or ["GraphTunnel", "Tu", "Korving", "UFU"])
