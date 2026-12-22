"""Reconstruct raw (ts, src, name, qtype) per development network, so v12's name-based scope filter and
v6 uniqueness gate can be scored with the same indexing as the frozen detectors (docs/v12_dev_pass_conditions.md).

Names were stripped from the stored dev tables for privacy; here they are re-read from the original sources
(Tu and GraphTunnel pcaps; UFU and Korving event tables) using the EXISTING generators of build_v7_records,
one capture at a time, and written straight to git-ignored parquet per network with a streaming writer, so a
full pcap is never held in memory. UFU is read last. qtype is mapped from the DNS type number to its name so
v11's qshares (which reads type names) works unchanged. src is made unique per network across captures.

    python -I scripts/run_isolated.py src.data.build_dev_names [tunnel|benign|all] [net ...]
"""
import gc
import sys

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from src.data.build_v7_records import captured, tabled
from src.data.inspect_quality import ROOT, load_config

QTYPE_NAME = {1: "A", 28: "AAAA", 12: "PTR", 65: "HTTPS", 16: "TXT", 10: "NULL", 5: "CNAME", 15: "MX", 33: "SRV",
              2: "NS", 6: "SOA", 255: "ANY", 257: "CAA", 43: "DS", 48: "DNSKEY", 99: "SPF", 249: "TKEY"}


def dev_dir():
    d = ROOT / load_config()["paths"]["raw_dir"] / "dev_names"
    d.mkdir(parents=True, exist_ok=True)
    return d


def name_of(code):
    try:
        return QTYPE_NAME.get(int(code), str(int(code)))
    except (ValueError, TypeError):
        return str(code).upper()


def ufu_original():
    """Re-extract UFU with the ORIGINAL query name (keep the `dnscat.` prefix), so v13's raw-name scope sees
    a routable dotted name instead of the stripped single-label form. Reads the event tables, not pcaps."""
    import pyarrow.parquet as pq
    proc = ROOT / load_config()["paths"]["processed_dir"]
    writer, total = None, 0
    path = dev_dir() / "UFU.parquet"
    for f in sorted((proc / "ufu_events").glob("*.parquet")):
        exfil = "exfil" in f.stem.lower()
        t = pq.read_table(f, columns=["ts", "src_ip", "qname", "label"], read_dictionary=["qname", "src_ip"]).to_pandas()
        q = pq.read_table(proc / "ufu_qtypes" / f.name)["qtype"].to_numpy()
        keep = (t["label"] == int(exfil)).to_numpy()
        cats = t["qname"].cat.categories.astype(str).str.lower().to_numpy()          # ORIGINAL, no strip_dnscat
        name = cats[t["qname"].cat.codes.to_numpy()[keep]]
        tool = "dnscat2" if exfil else "benign"
        slim = pd.DataFrame({"ts": t["ts"].to_numpy(float)[keep],
                             "src": [f"UFU|{f.stem}|{s}" for s in t["src_ip"].cat.codes.to_numpy()[keep]],
                             "name": name, "qtype": [name_of(x) for x in q[keep]],
                             "tool": tool, "site": "UFU", "capture": f.stem})
        table = pa.Table.from_pandas(slim, preserve_index=False)
        if writer is None:
            writer = pq.ParquetWriter(path, table.schema)
        writer.write_table(table)
        total += len(slim)
        print(f"UFU {f.stem} {tool}: +{len(slim):,} (total {total:,})", flush=True)
        del t, slim, table
        gc.collect()
    if writer is not None:
        writer.close()
    print(f"done UFU original: {total:,}")


def main(kind="all", nets=None):
    proc = ROOT / load_config()["paths"]["processed_dir"]
    writers, counts, done = {}, {}, set()
    for gen in (captured(), tabled(proc)):            # Tu, GraphTunnel (pcap) then Korving, UFU (tables)
        for net, site, cap, tool, d in gen:
            benign = tool == "benign"
            for other in [n for n in writers if n != net]:   # a network's captures are contiguous; close finished ones
                writers.pop(other).close()
                done.add(other)
                print(f"closed {other}", flush=True)
            if (kind == "tunnel" and benign) or (kind == "benign" and not benign) or (nets and net not in nets):
                del d
                gc.collect()
                continue
            slim = pd.DataFrame({
                "ts": d["ts"].astype(float).to_numpy(),
                "src": [f"{net}|{cap}|{s}" for s in d["src"].to_numpy()],
                "name": d["name"].astype(str).to_numpy(),
                "qtype": [name_of(q) for q in d["qtype"].to_numpy()],
                "tool": tool, "site": str(site), "capture": str(cap),
            })
            path = dev_dir() / f"{net}.parquet"
            table = pa.Table.from_pandas(slim, preserve_index=False)
            if net not in writers:
                writers[net] = pq.ParquetWriter(path, table.schema)
            writers[net].write_table(table)
            counts[net] = counts.get(net, 0) + len(slim)
            print(f"{net} {cap} {tool}: +{len(slim):,} (net total {counts[net]:,})", flush=True)
            del d, slim, table
            gc.collect()
    for w in writers.values():
        w.close()
    print("done:", {k: f"{v:,}" for k, v in counts.items()})


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "ufu_original":
        ufu_original()
    else:
        kind = sys.argv[1] if len(sys.argv) > 1 else "all"
        nets = sys.argv[2:] or None
        main(kind, nets)
