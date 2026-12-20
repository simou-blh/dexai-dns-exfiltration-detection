"""Record types and answer sizes per source, registered domain and 10 minutes (docs/v7_plan.md), for development only.

Tu and GraphTunnel: read again from the packet captures (queries to port 53, answers from port 53).
UFU and Korving-F: query types from the event tables, no answer sizes. CIC: neither, so it is absent.
Output: data/processed/v7/records.parquet (git-ignored): shares and means per window, the length of
the names only for the shortcut check, no name and no address. The input is untrusted:

    python -I scripts/run_isolated.py src.data.build_v7_records
"""
import gc
from collections import Counter

import dpkt
import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from src.data.build_tu_events import normalise, tcp_messages, tunnel_mask
from src.data.build_v7_tables import FAMILY
from src.data.download_graphtunnel import target
from src.data.download_tu import DEST
from src.data.inspect_hosts import addrs
from src.data.inspect_pcap import get_ip, open_reader
from src.data.inspect_pcap_failures import manual_question
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.tunnel.windows import MIN_QUERIES, split_name, strip_dnscat
from src.v4.longwin import registered_domain
from src.v7.folds import folder

LENGTH = 600
TYPES = {"txt": (16,), "null": (10,), "cname": (5,), "mx_srv": (15, 33)}


def messages(path, st):
    """(time, client address, name, type, size of the answer or -1) of every DNS message on port 53."""
    with open(path, "rb") as f:
        reader, _ = open_reader(f)
        dlt, packets = reader.datalink(), iter(reader)
        while True:
            try:
                ts, buf = next(packets)
            except StopIteration:
                return
            except (dpkt.Error, ValueError):
                st["ends_early"] += 1
                return
            try:
                ip = get_ip(dlt, buf)
                seg = ip.data if ip is not None else None
                if not isinstance(seg, (dpkt.udp.UDP, dpkt.tcp.TCP)) or 53 not in (seg.dport, seg.sport):
                    continue
                a = addrs(ip)
                for m in ([bytes(seg.data)] if isinstance(seg, dpkt.udp.UDP) else tcp_messages(bytes(seg.data))):
                    q = manual_question(m)
                    if q is None:
                        continue
                    if q[0] == 0 and seg.dport == 53:
                        yield float(ts), a[0], q[2], q[3] or 0, -1
                    elif q[0] == 1 and seg.sport == 53:
                        yield float(ts), a[1], q[2], q[3] or 0, len(m)
            except Exception:
                st["unparsed"] += 1


def read(paths):
    ts, src, name, qt, size, codes, seen, st = [], [], [], [], [], {}, {}, Counter()
    for p in paths:
        for t, s, q, k, z in messages(p, st):
            n = normalise(q)
            if n is None:
                continue
            ts.append(t)
            src.append(codes.setdefault(s, len(codes)))
            name.append(seen.setdefault(n, n))
            qt.append(k)
            size.append(z)
    d = pd.DataFrame({"ts": np.array(ts, float), "src": np.array(src, "int32"), "name": np.array(name, dtype=object), "qtype": np.array(qt, "int32"), "size": np.array(size, "int32")})
    return d.sort_values("ts", kind="stable").reset_index(drop=True)


def aggregate(d, tunnel):
    """One row per source, domain and 10 minutes with at least 5 queries."""
    code, uniq = pd.factorize(d["name"].to_numpy(object))
    parts = [registered_domain(q) for q in uniq]
    dom = np.zeros(len(uniq), int) if tunnel else pd.factorize(np.array([p[1] for p in parts], dtype=object))[0]
    w = np.floor((d["ts"].to_numpy() - d["ts"].iloc[0]) / LENGTH).astype(int)
    q = (d["size"] < 0).to_numpy() if "size" in d else np.ones(len(d), bool)
    x = pd.DataFrame({"src": d["src"].to_numpy(), "dom": dom[code], "w": w, "q": q.astype(float), "length": np.array([len(p[0]) for p in parts], float)[code] * q})
    for t, ids in TYPES.items():
        x[t] = np.isin(d["qtype"], ids) & q
    x["other"] = ~np.isin(d["qtype"], (1, 28, 12, 65)) & q       # anything but A, AAAA, PTR and HTTPS
    x["answers"], x["bytes"] = (~q).astype(float), np.where(q, 0, d["size"]) if "size" in d else 0.0
    g = x.groupby(["src", "dom", "w"]).sum()
    g = g[g["q"] >= MIN_QUERIES]
    out = pd.DataFrame({"queries": g["q"], "mean_length": g["length"] / g["q"], **{f"share_{t}": g[t] / g["q"] for t in (*TYPES, "other")},
                        "answer_bytes": np.where(g["answers"] > 0, g["bytes"] / g["answers"].clip(lower=1), np.nan)})
    return out.reset_index()


def captured():
    """(network, site, capture, tool, events) of Tu and GraphTunnel."""
    for r in pd.read_csv(OUT_DIR / "blind_tu_files.csv").itertuples():
        yield "Tu", "Tu ALEXA" if r.capture == "ALEXA" else "Tu daily", r.capture, r.tool, read([DEST / r.path.split("/")[-1]])
    files, c = pd.read_csv(OUT_DIR / "blind_graphtunnel_files.csv"), pd.read_csv(OUT_DIR / "blind_graphtunnel_counts.csv")
    kept = set(c.loc[c["kept"], "group"])
    for (group, tool), g in files[files["group"].isin(kept)].groupby(["group", "tool"], sort=True):
        yield "GraphTunnel", "GraphTunnel", group, FAMILY.get(tool, tool), read([target(p) for p in g["path"]])


def tabled(proc):
    """The same for UFU and Korving-F, from the event tables."""
    k = pd.read_parquet(proc / "korving_events.parquet")
    meta = pd.read_parquet(proc / "korving_names.parquet", columns=["group", "scenario", "tool"]).drop_duplicates()
    meta = dict(zip(meta["group"] + "/" + meta["scenario"], meta["tool"]))
    for s, g in k.groupby("scenario", sort=True):
        yield "Korving", "Korving", s, meta[s], pd.DataFrame({"ts": g["ts"].to_numpy(float), "src": 0, "name": g["qname"].str.lower().to_numpy(object), "qtype": g["qtype"].to_numpy()}).sort_values("ts").reset_index(drop=True)
    for f in sorted((proc / "ufu_events").glob("*.parquet")):
        exfil = "exfil" in f.stem.lower()
        t = pq.read_table(f, columns=["ts", "src_ip", "qname", "label"], read_dictionary=["qname", "src_ip"]).to_pandas()
        q = pq.read_table(proc / "ufu_qtypes" / f.name)["qtype"].to_numpy()
        keep = (t["label"] == int(exfil)).to_numpy()
        cats = t["qname"].cat.categories.astype(str).str.lower()
        cats = np.array([strip_dnscat(c) for c in cats] if exfil else list(cats), dtype=object)
        d = pd.DataFrame({"ts": t["ts"].to_numpy(float)[keep], "src": t["src_ip"].cat.codes.to_numpy()[keep], "name": cats[t["qname"].cat.codes.to_numpy()[keep]], "qtype": q[keep]})
        del t
        yield "UFU", "UFU", f.stem, "dnscat2" if exfil else "benign", d.sort_values("ts", kind="stable").reset_index(drop=True)


def main():
    proc, rows = ROOT / load_config()["paths"]["processed_dir"], []
    for source in (captured(), tabled(proc)):
        for net, site, cap, tool, d in source:
            benign = tool == "benign"
            if not benign and net != "UFU" and net != "Korving":          # tunnel only: main suffix and its client
                q = d["size"] < 0
                mask, _, _ = tunnel_mask(d.loc[q, "src"].to_numpy(), d.loc[q, "name"].to_numpy())
                first = d[q].iloc[int(np.argmax(mask))]
                top = split_name(first["name"])[1]
                d = d[(d["src"] == first["src"]) & np.array([split_name(n)[1] == top for n in d["name"]])].reset_index(drop=True)
            a = aggregate(d, not benign)
            rows.append(a.assign(net=net, site=site, capture=cap, tool=tool))
            if net != "Korving":
                print(f"{net} {cap} {tool}: {len(d):,} messages, {len(a):,} windows", flush=True)
            del d
            gc.collect()
    pd.concat(rows, ignore_index=True).to_parquet(folder() / "records.parquet", index=False)


if __name__ == "__main__":
    main()
