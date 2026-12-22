"""Loader for the corrected PARALLEL lab v2 capture (closed Docker lab; blind_test_protocol_v14.md,
v13_extension A2-A4). Differs from the v1 single-client lab (src/data/build_lab_events.py):

- collector.csv is HEADER-LESS with columns ts, src, qname, qtype, rcode, size (qtype "NULL" for
  iodine; rcode/size may be empty).
- four infected clients 10.53.1.11-14 and two benign 10.53.2.11-12 (role by subnet, not fixed IPs).
- the manifest has run_begin/run_end/client_start/client_done events, each run carrying its own
  registered domain (rNN.test), tool, mode, qtype, kind, emulated and not_measured flags.

Only counts ever leave the capture. No model is used here. The collector output is untrusted input, so
callers run it isolated (python -I). Tests exercise load_events/load_runs on small in-memory samples.
"""
import json

import pandas as pd

from src.data.inspect_quality import ROOT, load_config

INFECTED_PREFIX = "10.53.1."
BENIGN_PREFIX = "10.53.2."
COLS = ["ts", "src", "qname", "qtype", "rcode", "size"]


def lab_dir():
    return ROOT / load_config()["paths"]["raw_dir"] / "lab_v2"


def role_of(ip):
    ip = str(ip)
    if ip.startswith(INFECTED_PREFIX):
        return "infected"
    if ip.startswith(BENIGN_PREFIX):
        return "benign"
    return "other"


def load_events(path):
    """Header-less collector CSV -> clean events frame (ts, src, role, name, qtype).

    Pure: `path` may be a file path or a file-like object, so tests pass a StringIO. Keeps only the
    safe fields; the IP is kept as `src` (a string, not committed anywhere) so the scorer can factorise
    it to small ids per analysis. Rows with an empty query name are dropped.
    """
    d = pd.read_csv(path, header=None, names=COLS,
                    dtype={"src": str, "qname": str, "qtype": str},
                    encoding="latin-1", keep_default_na=False, na_values=[])
    d = d[d["qname"].notna() & (d["qname"].astype(str) != "")].copy()
    d["ts"] = pd.to_numeric(d["ts"], errors="coerce")
    d = d[d["ts"].notna()].copy()
    d["name"] = d["qname"].astype(str).str.rstrip(".").str.lower()
    d["role"] = d["src"].map(role_of)
    d["qtype"] = d["qtype"].astype(str).str.upper().replace({"": "NULL"})
    return d[["ts", "src", "role", "name", "qtype"]].sort_values("ts", kind="stable").reset_index(drop=True)


def load_runs(path):
    """manifest.jsonl -> one row per scheduled run (31), with the tool/mode/domain and the clock window.

    window_begin is the run_begin timestamp; window_end the run_end timestamp. The window is only a
    cross-check: the scorer attributes a query to a run by the run's registered domain, and reports any
    query to that domain outside its window rather than dropping it.
    """
    rows = [json.loads(l) for l in (path.open(encoding="utf-8") if hasattr(path, "open") else open(path, encoding="utf-8")) if l.strip()]
    begin = {r["run"]: r for r in rows if r.get("event") == "run_begin"}
    end = {r["run"]: r for r in rows if r.get("event") == "run_end"}
    out = []
    for run in sorted(end):
        e = end[run]
        b = begin.get(run, {})
        wbegin = float(b["ts"]) if "ts" in b else float(e["ts"]) - float(e.get("duration", 0) or 0)
        out.append({"run": int(run), "client_id": e.get("client_id"), "tool": e["tool"],
                    "mode": e["mode"], "qtype": e.get("qtype"), "kind": e.get("kind"),
                    "emulated": bool(e.get("emulated")), "not_measured": bool(e.get("not_measured")),
                    "domain": str(e["domain"]).rstrip(".").lower(),
                    "window_begin": wbegin, "window_end": float(e["ts"])})
    return pd.DataFrame(out, columns=["run", "client_id", "tool", "mode", "qtype", "kind",
                                      "emulated", "not_measured", "domain", "window_begin", "window_end"]
                        ).sort_values("run").reset_index(drop=True)


def main():
    d = load_events(lab_dir() / "collector.csv")
    runs = load_runs(lab_dir() / "manifest.jsonl")
    counts = d.groupby(["role", "qtype"]).size().unstack(fill_value=0)
    print(counts.to_string())
    print(f"{len(d):,} queries, {d['name'].nunique():,} distinct names, {len(runs)} runs, "
          f"{int(runs['not_measured'].sum())} not measured")


if __name__ == "__main__":
    main()
