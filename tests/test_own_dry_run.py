"""The synthetic own-capture fixture stays valid for Monday's blind test.

This is the fast guard. The full end-to-end dry-run (v3, v5, v6, then v7-v10) lives in
scripts/dry_run_own_capture.py; it builds the frozen detectors and is too slow for the
suite. Here we only check that the SYNTHETIC fixture is in the exact own-capture format
and loads through blind_own.load without tripping its guards, so the one-command Monday
script has something it can exercise.
"""
import csv
from pathlib import Path

from src.experiments import blind_own

FIX = Path(__file__).resolve().parent / "fixtures" / "own_capture_sample" / "queries.csv"


def test_fixture_has_the_capture_format():
    with FIX.open(encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader)
        assert header == ["ts", "name"], header
        first = next(reader)
    assert len(first) == 2
    float(first[0])                                              # ts parses as a float
    assert f"{float(first[0]):.6f}" == first[0]                 # written with six decimals


def test_fixture_loads_through_the_pipeline():
    ev = blind_own.load(FIX)                                     # raises SystemExit if < 49 recorded hours
    assert set(ev.columns) >= {"ts", "src", "name"}
    hours = int(((ev["ts"] - ev["ts"].min()) // blind_own.HOUR).max()) + 1
    assert hours == blind_own.NEEDED_HOURS                       # load keeps exactly the first 48 hours
    assert (ev["src"] == 0).all()
    windows, *_ = (blind_own.v3_windows(ev),)                   # v3 windowing runs without error
    assert windows is not None
