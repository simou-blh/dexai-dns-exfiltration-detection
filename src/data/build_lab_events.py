"""DNS query events of the CLOSED Docker lab (docs/blind_test_protocol_v11.md). Reads the collector log,
which the lab wrote with time, source, query name, query type, response code and response size only.

Output: data/raw/lab/lab_events.parquet (git-ignored) with ts, src (a number, not the address), role,
name, qtype, rcode, size; and the per-run manifest as data/raw/lab/lab_runs.csv (tool, mode, window).
Counts only in results/tables/lab_counts.csv: no query name, no address. No model is used here.
The collector output is untrusted input, so run it isolated:

    python -I scripts/run_isolated.py src.data.build_lab_events
"""
import json

import numpy as np
import pandas as pd

from src.data.inspect_quality import OUT_DIR, ROOT, load_config

ROLES = {"10.53.0.11": "infected", "10.53.0.12": "benign"}       # fixed addresses from lab/docker-compose.yml


def lab_dir():
    return ROOT / load_config()["paths"]["raw_dir"] / "lab"


def load_log(path):
    """Collector CSV -> a clean events frame. Pure: used by the tests on a small sample."""
    d = pd.read_csv(path, dtype={"qname": str, "qtype": str})
    d = d[d["qname"].notna() & (d["qname"] != "")].copy()
    d["name"] = d["qname"].str.rstrip(".").str.lower()
    d["role"] = d["src"].map(ROLES).fillna("other")
    d["src_id"] = pd.factorize(d["src"])[0]
    d["rcode"] = d.get("rcode", pd.Series(index=d.index, dtype=object)).fillna("")
    d["size"] = pd.to_numeric(d.get("size"), errors="coerce")
    return d[["ts", "src_id", "role", "name", "qtype", "rcode", "size"]].sort_values("ts", kind="stable").reset_index(drop=True)


def load_manifest(path):
    """manifest.jsonl -> one row per scheduled run with the clock window it occupied (begin..next begin)."""
    rows = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    runs = [r for r in rows if r.get("event") == "run_begin"]
    out = pd.DataFrame(runs)
    if out.empty:
        return out
    out = out.sort_values("ts")
    ends = [r["ts"] for r in rows if r.get("event") in ("run_begin", "done")]
    out["window_end"] = [min(e for e in ends if e > t) if any(e > t for e in ends) else t + 3600 for t in out["ts"]]
    return out[["run", "tool", "mode", "subzone", "ts", "window_end"]].rename(columns={"ts": "window_begin"})


def main():
    d = load_log(lab_dir() / "collector.csv")
    d.to_parquet(lab_dir() / "lab_events.parquet", index=False)
    man = load_manifest(lab_dir() / "manifest.jsonl") if (lab_dir() / "manifest.jsonl").exists() else pd.DataFrame()
    if not man.empty:
        man.to_csv(lab_dir() / "lab_runs.csv", index=False)
    counts = d.groupby(["role", "qtype"]).size().unstack(fill_value=0)
    counts["total"] = counts.sum(axis=1)
    counts.to_csv(OUT_DIR / "lab_counts.csv")
    print(counts.to_string())
    print(f"{len(d):,} queries, {d['name'].nunique():,} distinct names, {len(man)} runs" if not man.empty else f"{len(d):,} queries")


if __name__ == "__main__":
    main()
