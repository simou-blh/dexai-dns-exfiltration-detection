"""Make a small SYNTHETIC capture in the exact own-capture format (ts, name), for the Monday dry-run.

This writes tests/fixtures/own_capture_sample/queries.csv with the two columns src.data.own_capture_log
produces. It is entirely invented benign-looking traffic over 49 recorded hours; it is NOT the owner's
capture and is never confused with it. It exists so the scoring pipeline can be exercised end to end
without reading data/raw/own_capture. Regenerate with:

    python tests/fixtures/make_own_capture_sample.py
"""
import csv
from pathlib import Path

import numpy as np

OUT = Path(__file__).resolve().parent / "own_capture_sample" / "queries.csv"
T0 = 1_700_000_000.0
HOURS = 49                                                       # one more than the 48 the protocol needs
DOMAINS = ["google.com", "github.com", "cloudflare.com", "wikipedia.org", "office365.com",
           "apple.com", "mozilla.org", "cdn.jsdelivr.net", "quad9.net", "ubuntu.com"]
SUBS = ["www", "mail", "api", "cdn", "login", "static", "assets", "fonts", ""]


def name(rng):
    d = DOMAINS[rng.integers(len(DOMAINS))]
    s = SUBS[rng.integers(len(SUBS))]
    return f"{s}.{d}" if s else d


def main():
    rng = np.random.default_rng(20261222)
    rows = []
    for h in range(HOURS):
        base = T0 + h * 3600
        for _ in range(rng.integers(40, 70)):                   # ordinary lookups spread through the hour
            rows.append((base + float(rng.uniform(0, 3600)), name(rng)))
        if h % 24 == 2:                                         # one short machine-like burst a day -> a v3 window
            start = base + 1800
            for i in range(14):
                rows.append((start + i * 2.5, f"job{i}.api.github.com"))
        if h % 24 == 9:                                         # a handful of never-seen-before subdomains
            for _ in range(rng.integers(6, 12)):
                label = "".join(rng.choice(list("abcdefghijklmnopqrstuvwxyz"), rng.integers(4, 10)))
                rows.append((base + float(rng.uniform(0, 3600)), f"{label}.cloudflare.com"))
    rows.sort()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ts", "name"])
        w.writerows((f"{t:.6f}", n) for t, n in rows)
    print(f"wrote {len(rows):,} rows over {HOURS} hours to {OUT}")


if __name__ == "__main__":
    main()
