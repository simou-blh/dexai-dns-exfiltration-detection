"""Rotating CSV of query times, names and DNS query type in data/live/<label>/ (git-ignored).

Only the question is kept: the time, the queried name and the record type (A, TXT, ...), read from the
question section. Never an address, never an answer, never a payload. Logs written before the query type
was recorded have two columns (ts, name); they keep working and their query type reads as absent, so the
Déguisement layer stays inactive (grey) for them."""
import csv
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from src.data.inspect_quality import ROOT

LIVE = ROOT / "data" / "live"
MAX_BYTES, MAX_FILES = 5_000_000, 20             # about 100 MB at most; the oldest file is deleted


def folder(label, root=None):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", label):
        raise ValueError("a label has only small letters, digits and hyphens")
    return Path(LIVE if root is None else root) / label


def use_root(root):
    """Read and write the live logs in another folder from now on, e.g. a throw-away rehearsal log
    (src.live.rehearse), so that a test never touches the real data/live. The dashboard calls it for
    `streamlit run dashboard/app.py -- --live-root <folder>`."""
    global LIVE
    LIVE = Path(root).resolve()


HEADER = ["ts", "name", "qtype"]


def files(d):
    return sorted(Path(d).glob("queries_*.csv"))


def _header(f):
    with open(f, encoding="utf-8") as h:
        return next(csv.reader(h), [])


def append(rows, d, now=None, max_bytes=MAX_BYTES, max_files=MAX_FILES):
    """rows: (time, name) or (time, name, qtype). Starts a new file when the last one is full -- and also
    when the last one is an old two-column file, so a file is never a mix of the two schemas. Deletes the
    oldest files past the limit."""
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    norm = [(r[0], r[1], r[2] if len(r) > 2 else "") for r in rows]
    old = files(d)
    if old and old[-1].stat().st_size < max_bytes and _header(old[-1]) == HEADER:
        f = old[-1]
    else:
        f = d / f"queries_{(now or datetime.now(timezone.utc)).strftime('%Y%m%dT%H%M%S%f')}.csv"
    new = not f.exists()
    with open(f, "a", newline="", encoding="utf-8") as h:
        w = csv.writer(h)
        if new:
            w.writerow(HEADER)
        w.writerows((f"{t:.6f}", n, qt) for t, n, qt in norm)
    for x in files(d)[:-max_files]:
        x.unlink()
    return f


def read(d, dedupe=True):
    """All rows, with a `qtype` column. Old two-column files have no query type, so theirs reads as "" .
    dedupe: drop a row whose time and name were already seen (capture chunks of a PC can overlap). A
    central server's log has one line per query, so its client logs are read with dedupe=False."""
    parts = []
    for f in files(d):
        df = pd.read_csv(f, dtype={"name": str, "qtype": str}, keep_default_na=False)
        if "qtype" not in df.columns:                    # an old log written before the query type was recorded
            df["qtype"] = ""
        parts.append(df[HEADER])
    if not parts:
        return pd.DataFrame({"ts": pd.Series(dtype=float), "name": pd.Series(dtype=object), "qtype": pd.Series(dtype=object)})
    rows = pd.concat(parts, ignore_index=True)
    return rows.drop_duplicates(["ts", "name"]) if dedupe else rows


def labels(root=None):
    """Sources that have a log."""
    root = LIVE if root is None else root
    return sorted(p.name for p in Path(root).iterdir() if p.is_dir() and files(p)) if Path(root).exists() else []
