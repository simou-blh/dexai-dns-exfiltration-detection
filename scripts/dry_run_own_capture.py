"""Dry-run of Monday's own-capture scoring on the SYNTHETIC fixture, end to end.

Runs v3, v5, v6 and then v7-v10 on tests/fixtures/own_capture_sample/queries.csv, exactly
the code paths that scripts/score_own_capture.ps1 drives on the real capture, but WITHOUT
reading data/raw/own_capture and WITHOUT writing any results/tables/blind_own_*.csv (so it
never consumes the once-only real run). It builds the frozen detectors and checks every
frozen reference, so it also proves the pipeline is reproducible. It is slow (it fits the
five v3 seeds); it is not part of the pytest suite. Run it by hand:

    python scripts/dry_run_own_capture.py
"""
import gc
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.data.inspect_quality import OUT_DIR                     # noqa: E402
from src.experiments import blind_own                            # noqa: E402
from src.live.engine import detectors                            # noqa: E402
from src.v3.final import FinalV3                                 # noqa: E402
from src.v3.pipeline import SEEDS, Data                          # noqa: E402
from src.v5.final import FinalV5                                 # noqa: E402
from src.v6.final import FinalV6                                 # noqa: E402
from src.v7 import own as v7_own                                 # noqa: E402
from src.v7.final import FinalV7                                 # noqa: E402
from src.v8 import own as v8_own                                 # noqa: E402
from src.v8.final import FinalV8                                 # noqa: E402
from src.v9 import own as v9_own                                 # noqa: E402
from src.v9.final import FinalV9                                 # noqa: E402
from src.v10.final import FinalV10                               # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "own_capture_sample" / "queries.csv"


def score_v3v5v6(ev):
    """Mirror blind_own.main for v3, v5 and v6, writing nothing to disk."""
    five, six = FinalV5(), FinalV6()
    five.check()
    six.check()
    print("v5, v6 reproduced", flush=True)
    tunnels, cells = blind_own.injected(ev)
    both = (pd.concat([ev[["ts", "src", "name"]], tunnels[["ts", "src", "name"]]], ignore_index=True)
            .sort_values("ts", kind="stable").reset_index(drop=True))
    f5, f6, caught = blind_own.score_long(ev, both, five.methods(), six.methods())
    windows, fast = blind_own.v3_windows(ev), blind_own.tunnel_windows(tunnels)
    ref = pd.read_csv(OUT_DIR / "v3_final_reference.csv", dtype=str).set_index("seed")
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))["final"]
    rows, data = [], Data()
    for seed in SEEDS:
        model = FinalV3(data, seed, choice)
        diff = [k for k, v in model.reference().items() if k != "seed" and str(v) != ref.loc[str(seed), k]]
        assert not diff, f"v3 seed {seed} not reproduced: {diff}"
        rows += [{"seed": seed, "rule": r, "windows": len(hit), "false_alarms": int(hit.sum())}
                 for r, hit in blind_own.score_v3(model, *windows).items()]
        caught[f"v3 and, seed {seed}"] = set() if fast is None else set(fast[0].loc[blind_own.score_v3(model, *fast)["and"], "id"])
        del model
        gc.collect()
    v3 = pd.DataFrame(rows)
    print("v3 false alarms by rule:\n", v3.groupby("rule")["false_alarms"].sum().to_string())
    print("v5 units/false alarms:\n", f5[["method", "units", "false_alarms"]].to_string(index=False))
    print("v6 units/false alarms:\n", f6[["method", "units", "false_alarms"]].to_string(index=False))
    print("injected SYNTHETIC tunnels:", len(cells), flush=True)


def score_later(ev):
    det = detectors()
    FinalV7().check()
    for label, final, scorer in (("v7", FinalV7(), v7_own.score), ("v8", FinalV8(), v8_own.score),
                                 ("v9", FinalV9(), v9_own.score), ("v10", FinalV10(), v9_own.score)):
        rows, tun = scorer(ev, det, final)
        mal = {m: int(rows.loc[rows["method"] == m, "malicious"].iloc[0]) for m in ("v3+v6", label) if (rows["method"] == m).any()}
        print(f"{label}: methods {list(rows['method'])}; MALICIOUS {mal}; tunnel rows {len(tun)}", flush=True)


def main():
    ev = blind_own.load(FIX)
    print(f"loaded {len(ev)} events, {ev['name'].nunique()} names, "
          f"{int(((ev['ts'] - ev['ts'].min()) // 3600).max()) + 1} hours", flush=True)
    score_v3v5v6(ev)
    score_later(ev)
    print("DRY RUN OK")


if __name__ == "__main__":
    main()
