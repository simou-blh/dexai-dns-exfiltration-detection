"""Benign-traffic input for v11 blind test 2: CTU-SME-11 (doi 10.5281/zenodo.7958259, CC BY 4.0).

Two device archives sit in data/raw/ctu_sme_11/ (git-ignored, checksums verified against Zenodo). This
module STREAMS each .tar.bz2 and reads ONLY the Zeek dns.log.labeled members (one per day directory); it
never extracts or writes the pcaps. Output, git-ignored: data/raw/ctu_sme_11/dns_<device>.parquet with
ts, src (the device IP as a small code, not stored as an address beyond the capture), name, qtype, rcode,
label, detailedlabel, day. Only counts/rates ever leave this file; no query name or address is committed.

    python -I scripts/run_isolated.py src.data.build_ctu_sme11
"""
import sys
import tarfile
from pathlib import Path

import pandas as pd

from src.data.inspect_quality import ROOT, load_config

WANT = ["ts", "id.orig_h", "query", "qtype_name", "rcode_name", "label", "detailedlabel"]
ARCHIVES = {
    "Windows7AD": "CTU-SME-11_Experiment-VM-Microsoft-Windows7AD-1_v1.0.0.tar.bz2",
    "iPhone-Xs": "CTU-SME-11_Hardware-Smartphone-iOS-iPhone-Xs-1_v1.0.0.tar.bz2",
    # New benign devices for the v13 adoption extension (docs/blind_test_protocol_v13_extension.md §4.1).
    "Windows7full-2": "CTU-SME-11_Experiment-VM-Microsoft-Windows7full-2_v1.0.0.tar.bz2",
    "Nokia-TA1043-1": "CTU-SME-11_Hardware-Smartphone-Android-Nokia-TA1043-1_v1.0.0.tar.bz2",
    # New benign device for the v14 adoption test (docs/blind_test_protocol_v14.md §5); MD5 verified
    # against Zenodo (91c0bbf728c153cfd2e40752316fcf7b) before first use; previously the unopened reserve.
    "Windows7full-3": "CTU-SME-11_Experiment-VM-Microsoft-Windows7full-3_v1.0.0.tar.bz2",
}


def ctu_dir():
    return ROOT / load_config()["paths"]["raw_dir"] / "ctu_sme_11"


def rows(path):
    """Stream one archive; yield (day, field->value) for every data line of every dns.log.labeled member."""
    tf = tarfile.open(path, "r|bz2")                     # stream mode: sequential, low memory, pcaps never written
    for m in tf:
        if not (m.isfile() and m.name.endswith("dns.log.labeled")):
            continue
        parts = m.name.split("/")
        day = next((p for p in parts if p[:2] == "20" and p.count("-") == 2), "?")   # .../2023-02-22/zeek/...
        idx = None
        f = tf.extractfile(m)
        for raw in f:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.startswith("#fields"):
                cols = line.split("\t")[1:]
                idx = {w: cols.index(w) for w in WANT if w in cols}
                continue
            if line.startswith("#") or idx is None or not line:
                continue
            c = line.split("\t")
            if len(c) <= max(idx.values()):
                continue
            yield day, {w: c[i] for w, i in idx.items()}


def build(device):
    path = ctu_dir() / ARCHIVES[device]
    days, recs = [], {w: [] for w in WANT}
    for day, r in rows(path):
        days.append(day)
        for w in WANT:
            recs[w].append(r.get(w, "-"))
    d = pd.DataFrame(recs)
    d["day"] = days
    d["ts"] = pd.to_numeric(d["ts"], errors="coerce")
    d = d.dropna(subset=["ts"]).reset_index(drop=True)
    d["src"] = pd.factorize(d["id.orig_h"])[0]            # device IP -> small code; the address is not kept
    out = d[["ts", "src", "query", "qtype_name", "rcode_name", "label", "detailedlabel", "day"]].rename(
        columns={"query": "name", "qtype_name": "qtype", "rcode_name": "rcode"})
    out.to_parquet(ctu_dir() / f"dns_{device}.parquet", index=False)
    return out


def main():
    for device in (sys.argv[1:] or ARCHIVES):
        out = build(device)
        print(f"\n==== {device}: {len(out):,} dns rows, {out['day'].nunique()} days, {out['src'].nunique()} source(s) ====", flush=True)
        print("days:", sorted(out["day"].unique()))
        print("label counts:", out["label"].value_counts(dropna=False).to_dict())
        print("qtype counts (top):", out["qtype"].value_counts().head(12).to_dict())


if __name__ == "__main__":
    main()
