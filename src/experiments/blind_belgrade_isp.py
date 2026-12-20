"""Blind test of the frozen final system v3+v6 on the Belgrade ISP dataset
(DNS Exfiltration Dataset, University of Belgrade, Mendeley Data V3, 2023,
doi:10.17632/c4n7fckkz3.3, CC BY 4.0).

Protocol: docs/blind_test_protocol_belgrade_isp.md (committed before this ran). Nothing is
trained, tuned or threshold-changed here; the detectors reproduce their frozen references
through src.live.engine, which stops if a frozen file changed. The raw data is never written
out; only count/rate tables under results/tables/blind_belgrade_isp_*.csv are produced.

Untrusted input: run under python -I.

    python -I scripts/run_isolated.py src.experiments.blind_belgrade_isp
"""
import csv
import shutil
import sys

import numpy as np
import pandas as pd

from src.data.build_v6_tables import benign_units
from src.data.inspect_quality import OUT_DIR, ROOT
from src.live.engine import detectors, score
from src.v5.core import baseline_hours
from src.v6 import core

BELGRADE = ROOT / "data" / "raw" / "belgrade_isp"
SHARDS = BELGRADE / "_shards"
MAIN, MOD = BELGRADE / "dataset.csv", BELGRADE / "dataset_modified.csv"
ATTACK_DOMS = ("e5.sk", "dnsresearch.ml", "mcafee.com")
K = 48                                                   # benign shards, by hash(user_ip)
MAL, REV = "MALICIOUS", "REVIEW"
I = {"user_ip": 0, "domain": 1, "timestamp": 2, "attack": 3, "request": 4}


def parse(row, unit_ms):
    """-> (sec:int, ip, name, is_attack) or None. request is the full FQDN; ts ms or s."""
    if len(row) < 5:
        return None
    lab = row[I["attack"]].strip().lower()
    if lab not in ("true", "1", "false", "0"):
        return None
    try:
        sec = int(row[I["timestamp"]]) // (1000 if unit_ms else 1)
    except ValueError:
        return None
    return sec, row[I["user_ip"]], row[I["request"]], lab in ("true", "1")


def shard_benign(path, unit_ms):
    """Stream the file once: write benign rows to K shards (whole clients per shard), keep the
    attack rows in memory, and return t0, scored_from and the attack frame."""
    if SHARDS.exists():
        shutil.rmtree(SHARDS)
    SHARDS.mkdir(parents=True)
    files = [open(SHARDS / f"s{i}.csv", "w", newline="", encoding="utf-8") for i in range(K)]
    writers = [csv.writer(f) for f in files]
    attack, secs, hours = [], [], set()
    tmin = None
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.reader(f):
            p = parse(row, unit_ms)
            if p is None:
                continue
            sec, ip, name, is_atk = p
            tmin = sec if tmin is None else min(tmin, sec)
            hours.add(sec // 3600)
            if is_atk:
                attack.append((sec, ip, name, row[I["domain"]]))
            else:
                writers[hash(ip) % K].writerow([sec, ip, name])
    for f in files:
        f.close()
    t0 = float(tmin)
    rel = np.array(sorted(h - tmin // 3600 for h in hours))
    scored_from = int(len(baseline_hours(rel)))
    atk = pd.DataFrame(attack, columns=["ts", "src", "name", "zdom"])
    print(f"benign sharded into {K}; attack rows={len(atk):,}; recorded hours={len(rel)}; "
          f"baseline={scored_from}; t0={t0}", flush=True)
    return t0, scored_from, len(rel), atk


def global_level(t0, scored_from):
    """v6's frozen-percentile limit over the baseline hours of the whole benign network."""
    base = []
    for i in range(K):
        ev = pd.read_csv(SHARDS / f"s{i}.csv", header=None, names=["ts", "src", "name"],
                         dtype={"ts": "int64", "src": str, "name": str}, keep_default_na=False)
        if ev.empty:
            continue
        u, _ = benign_units(ev, t0)
        u = u[((u["hour"]) < scored_from)]
        if len(u):
            base.append(u[list(core.STATS)].copy())
        print(f"  baseline units from shard {i}: {0 if not len(u) else len(u):,}", flush=True)
    first = pd.concat(base, ignore_index=True) if base else pd.DataFrame(columns=list(core.STATS))
    level = core.limits(first) if len(first) else dict(core.FLOOR)
    print(f"baseline units total={len(first):,}; v6 limit({core.STATS})={level}", flush=True)
    return level


def tally_scored(rows, scored_from):
    """v3 windows and v6 units in the scored hours, as (counts df, per-host decisions)."""
    rows = rows[rows["start"] >= scored_from]
    out = {}
    for det in ("v3", "v6"):
        d = rows[rows["detector"] == det]["decision"]
        out[det] = {"units": int(len(d)), "malicious": int((d == MAL).sum()), "review": int((d == REV).sum())}
    host = rows.groupby("host")["decision"].agg(alert=lambda s: (s == MAL).any(), review=lambda s: int((s == REV).sum()))
    return out, host


def score_benign(det, t0, scored_from, n_hours, level):
    v3 = {"units": 0, "malicious": 0, "review": 0}
    v6 = {"units": 0, "malicious": 0, "review": 0}
    clients = clients_alerted = reviews = 0
    for i in range(K):
        ev = pd.read_csv(SHARDS / f"s{i}.csv", header=None, names=["ts", "src", "name"],
                         dtype={"ts": "int64", "src": str, "name": str}, keep_default_na=False)
        if ev.empty:
            continue
        ev = ev.sort_values("ts", kind="stable").reset_index(drop=True)
        rows, _, _ = score(ev, det, t0=t0, level=level, scored_from=scored_from)
        counts, host = tally_scored(rows, scored_from)
        for k in v3:
            v3[k] += counts["v3"][k]
            v6[k] += counts["v6"][k]
        clients += len(host)
        clients_alerted += int(host["alert"].sum())
        reviews += int(host["review"].sum())
        print(f"  benign shard {i}: rows={len(ev):,} v3_units={counts['v3']['units']:,} "
              f"v6_units={counts['v6']['units']:,} alerts(v3+v6)={counts['v3']['malicious']+counts['v6']['malicious']:,}", flush=True)
    scored_hours = n_hours - scored_from
    days = scored_hours / 24
    return v3, v6, {"clients_judged": clients, "clients_alerted": clients_alerted,
                    "reviews_total": reviews, "scored_hours": scored_hours,
                    "review_per_client_per_day": (reviews / clients / days) if clients else 0.0}


def score_attack(det, atk, t0, scored_from, level, name, scored_only=True):
    """Recall per attack domain. Returns a rows df with one line per domain and detector."""
    rows, _, _ = score(atk[["ts", "src", "name"]], det, t0=t0, level=level, scored_from=scored_from)
    if scored_only:
        rows = rows[rows["start"] >= scored_from]
    out = []
    for d in ("v3", "v6"):
        g = rows[rows["detector"] == d]
        for dom, gg in g.groupby("domain"):
            n = len(gg)
            mal = int((gg["decision"] == MAL).sum())
            rev = int((gg["decision"] == REV).sum())
            out.append({"source": name, "domain": dom, "detector": d, "unit": "window" if d == "v3" else "source-domain-hour",
                        "n": n, "malicious": mal, "review": rev,
                        "malicious_pct": round(100 * mal / n, 2) if n else 0.0,
                        "mal_or_review_pct": round(100 * (mal + rev) / n, 2) if n else 0.0})
    return pd.DataFrame(out)


def main():
    det = detectors()
    print("frozen v3+v6 reproduced", flush=True)

    t0, scored_from, n_hours, atk = shard_benign(MAIN, unit_ms=True)
    level = global_level(t0, scored_from)

    v3, v6, clients = score_benign(det, t0, scored_from, n_hours, level)
    benign = pd.DataFrame([
        {"detector": "v3", "unit": "60-second window", **v3, "fpr_malicious_pct": round(100 * v3["malicious"] / v3["units"], 4) if v3["units"] else 0.0,
         "review_pct": round(100 * v3["review"] / v3["units"], 4) if v3["units"] else 0.0, "target_met": (v3["units"] and v3["malicious"] / v3["units"] < 0.01)},
        {"detector": "v6", "unit": "source-domain-hour", **v6, "fpr_malicious_pct": round(100 * v6["malicious"] / v6["units"], 4) if v6["units"] else 0.0,
         "review_pct": round(100 * v6["review"] / v6["units"], 4) if v6["units"] else 0.0, "target_met": (v6["units"] and v6["malicious"] / v6["units"] < 0.01)},
    ])
    benign.to_csv(OUT_DIR / "blind_belgrade_isp_benign.csv", index=False)
    review = pd.DataFrame([clients | {"clients_alert_pct": round(100 * clients["clients_alerted"] / clients["clients_judged"], 4) if clients["clients_judged"] else 0.0}])
    review.to_csv(OUT_DIR / "blind_belgrade_isp_review.csv", index=False)

    tools = score_attack(det, atk, t0, scored_from, level, "dataset.csv")
    tools = tools[tools["domain"].isin(ATTACK_DOMS)].sort_values(["domain", "detector"])
    tools.to_csv(OUT_DIR / "blind_belgrade_isp_tools.csv", index=False)

    # dataset_modified.csv has no header; columns 0..4 = user_ip,domain,timestamp,attack,request
    mod = pd.read_csv(MOD, header=None, dtype=str, keep_default_na=False)
    modf = pd.DataFrame({"ts": mod.iloc[:, 2].astype("int64"), "src": mod.iloc[:, 0], "name": mod.iloc[:, 4]})
    t0m = float(modf["ts"].min())
    modrows = score_attack(det, modf, t0m, 0, level, "dataset_modified.csv", scored_only=False)
    modrows.to_csv(OUT_DIR / "blind_belgrade_isp_modified.csv", index=False)

    summary = pd.concat([
        benign.assign(part="benign_fp")[["part", "detector", "unit", "units", "malicious", "fpr_malicious_pct", "target_met"]],
    ], ignore_index=True)
    summary.to_csv(OUT_DIR / "blind_belgrade_isp_summary.csv", index=False)

    print("\n=== benign false positives (scored hours) ===")
    print(benign.to_string(index=False))
    print("\n=== review per client ===")
    print(review.to_string(index=False))
    print("\n=== tunnel recall per attack domain (dataset.csv, scored hours) ===")
    print(tools.to_string(index=False))
    print("\n=== dataset_modified.csv (attack only) ===")
    print(modrows.to_string(index=False))
    shutil.rmtree(SHARDS, ignore_errors=True)
    print("\nblind_belgrade_isp done; shards removed")


if __name__ == "__main__":
    main()
