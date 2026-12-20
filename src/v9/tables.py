"""Tunnels of the outer test of v9, made by the code of v8 with new seeds (docs/v9_plan.md, section 3). Git-ignored.

Run from the project root:  python -m src.v9.tables
"""
from src.v7.folds import folder
from src.v8 import encoded

OUTER, OUTER_REPLAY, OUTER_SEEDS = "outer9", 71, (2051, 2052)

if __name__ == "__main__":
    encoded.OUTER, encoded.OUTER_REPLAY, encoded.OUTER_SEEDS = OUTER, OUTER_REPLAY, OUTER_SEEDS
    encoded.outer_tunnels()
    if not (folder() / f"tunnels_{OUTER}" / "encoded.parquet").exists():
        encoded.encoded(f"tunnels_{OUTER}")
    print("done")
