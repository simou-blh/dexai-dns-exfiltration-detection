"""Windows of 60 seconds, 5 and 10 minutes for detector v7 (docs/v7_plan.md). Output in data/processed/v7/ (git-ignored).

The units are those of v6 (data/processed/v6/benign.parquet): one source, registered domain
and active hour. Every window belongs to the unit of its domain and of the hour in which it
begins. One folder per stream: benign_<k> and, for the tunnels, tunnels_dev and tunnels_outer
(recorded, and SYNTHETIC). Nothing here fits or chooses anything. Counts: results/tables/v7_counts.csv.

Run from the project root:  python -m src.data.build_v7_tables benign | dev | outer
"""
import gc
import sys

import numpy as np
import pandas as pd

from src.data import build_v6_tables as v6t
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.live.engine import window_keys
from src.tunnel.windows import MIN_QUERIES, build_windows, split_name
from src.v4.longwin import DAY, HOUR, registered_domain, trailing
from src.v5 import synthetic
from src.v6 import adversary, core
from src.v7 import bursts
from src.v7.folds import folder

LENGTHS, SAME_S = (300, 600), 1.0                                # queries under a second apart are one look-up (A and AAAA)
REPLAY = {"dev": 42, "outer": 47}
SEEDS = {"dev": (adversary.DEV_SEED, bursts.DEV_SEED), "outer": (2033, bursts.OUTER_SEED)}
FAMILY = {"AndIodine": "iodine"}


def windows(ts, src, domain, name, length):
    """One row per source, domain and window of `length` seconds with at least 5 queries; ts counts from the origin.

    Returns the rows and the (window, name) pairs. new: names that nobody asked for in the 24 h before the window.
    gap_sd: spread of the decimal logarithm of the time between look-ups, small for a machine-like rhythm.
    """
    w = np.floor(ts / length).astype(np.int64)
    key = (src.astype(np.int64) * (int(domain.max()) + 1) + domain) * (int(w.max()) + 1) + w
    g, first = pd.factorize(key, sort=True)
    big = np.flatnonzero(np.bincount(g) >= MIN_QUERIES)
    new_id = np.full(len(first), -1)
    new_id[big] = np.arange(len(big))
    o = np.lexsort((ts, name))                                   # time since the last query for the same name, by anyone
    before = np.full(len(ts), np.inf)
    same = name[o][1:] == name[o][:-1]
    before[o[1:][same]] = np.diff(ts[o])[same]
    pos = np.flatnonzero(new_id[g] >= 0)
    g, n = new_id[g[pos]], len(big)
    pos, g = pos[np.lexsort((ts[pos], g))], np.sort(g, kind="stable")
    t, same_w = ts[pos], np.r_[False, g[1:] == g[:-1]] if len(g) else np.zeros(0, bool)
    d = pd.DataFrame({"window": g, "name": name[pos], "before": before[pos]}).drop_duplicates(["window", "name"])
    gap = np.diff(t, prepend=t[:1])
    ok = same_w & (gap >= SAME_S)
    lg, k = np.log10(gap[ok]), np.bincount(g[ok], minlength=n)
    mean = np.bincount(g[ok], weights=lg, minlength=n) / np.maximum(k, 1)
    var = np.bincount(g[ok], weights=lg ** 2, minlength=n) / np.maximum(k, 1) - mean ** 2
    begin = np.searchsorted(g, np.arange(n))
    end = np.searchsorted(g, np.arange(n), "right") - 1
    out = pd.DataFrame({"src": src[pos[begin]], "domain": domain[pos[begin]], "start": w[pos[begin]] * length / HOUR, "length": length,
                        "n_queries": np.bincount(g, minlength=n), "n_unique": np.bincount(d["window"], minlength=n),
                        "n_new": np.bincount(d["window"], weights=d["before"] > DAY * HOUR, minlength=n).astype(int),
                        "active_s": t[end] - t[begin], "gaps": k, "gap_sd": np.where(k >= 3, np.sqrt(np.maximum(var, 0)), np.nan)})
    return out, d[["window", "name"]].reset_index(drop=True)


def rhythm(ts, src, domain):
    """Spread of the log time between look-ups of a source and domain over the last 6 hours, per active hour."""
    key = src.astype(np.int64) * (int(domain.max()) + 1) + domain
    o = np.lexsort((ts, key))
    k, t = key[o], ts[o]
    gap = np.diff(t, prepend=t[:1])
    ok = np.r_[False, k[1:] == k[:-1]] & (gap >= SAME_S)
    g = pd.DataFrame({"k": k[ok], "hour": np.floor(t[ok] / HOUR).astype(int), "n": 1.0, "x": np.log10(gap[ok])})
    g["xx"] = g["x"] ** 2
    g = g.groupby(["k", "hour"]).sum().reset_index()
    n, x, xx = (trailing(g["k"].to_numpy(), g["hour"].to_numpy(), g["k"].to_numpy(), g["hour"].to_numpy(), g["hour"].to_numpy() + 6, g[c].to_numpy())
                for c in ("n", "x", "xx"))
    sd = np.sqrt(np.maximum(xx / n - (x / n) ** 2, 0))
    base = int(domain.max()) + 1
    return pd.DataFrame({"src": g["k"] // base, "domain": g["k"] % base, "hour": g["hour"], "gaps_6h": n, "gap_sd_6h": np.where(n >= 5, sd, np.nan)})


def tables(ts, src, names, domain_of=None):
    """All windows of a stream. ts from the origin, src as integers, names in lower case.

    domain_of: domain code per query when it is known (tunnels); else the registered domain."""
    ts, src = np.asarray(ts, float), np.asarray(src).astype(np.int64)
    code, uniq = pd.factorize(np.asarray(names, dtype=object))
    sub, subs = pd.factorize(np.array([split_name(q)[0] for q in uniq], dtype=object))
    if domain_of is None:
        dom, domains = pd.factorize(np.array([registered_domain(q)[1] for q in uniq], dtype=object))
        dom = dom[code]
    else:
        dom, domains = np.asarray(domain_of), None
    wins, pairs, n = [], [], 0
    item, owner = code, np.arange(len(uniq))
    if domain_of is not None:                                    # every tunnel is alone: the same name in another tunnel is another name
        item, seen = pd.factorize(src * len(uniq) + code)
        owner = seen % len(uniq)
    for length in LENGTHS:
        w, p = windows(ts, src, dom, item, length)
        wins.append(w)
        pairs.append(pd.DataFrame({"window": p["window"] + n, "sub": sub[owner[p["name"]]], "n_names": 1}))
        n += len(w)
    ev = pd.DataFrame({"ts": ts, "src": src, "name": uniq[code]})
    keys = window_keys(ev, 0.0)
    w, p, _ = build_windows(ev["ts"], ev["src"], ev["name"], np.zeros(len(ev)), 0.0, "suffix", 10**9, 42)
    if not np.array_equal(keys["n"].to_numpy(), w["n_queries"].to_numpy()):
        raise RuntimeError("windows and keys do not match")
    del ev
    w = w.assign(src=keys["host"].to_numpy(), start=keys["start"].to_numpy(), length=60)
    w["domain"] = -1 if domains is None else pd.Index(domains).get_indexer(keys["domain"])
    wins.append(w[["src", "domain", "start", "length", "n_queries", "n_unique", "active_s"]])
    index = pd.Index(subs)
    pairs.append(pd.DataFrame({"window": p["window"] + n, "sub": index.get_indexer(p["sub"]), "n_names": p["n_names"]}))
    win, pairs = pd.concat(wins, ignore_index=True), pd.concat(pairs, ignore_index=True)
    pairs = pairs.groupby(["window", "sub"])["n_names"].sum().reset_index()
    used, inv = np.unique(pairs["sub"], return_inverse=True)     # keep only names that occur in a window
    pairs["sub"] = inv
    r = rhythm(ts, src, dom)
    win["hour"] = np.floor(win["start"] + 1e-9).astype(int)
    if domains is not None:
        for x in (win, r):
            x["name"] = domains[x["domain"]]
    return {"windows": win.drop(columns="domain"), "pairs": pairs, "names": pd.DataFrame({"sub": np.asarray(subs, dtype=object)[used]}),
            "rhythm": r.drop(columns="domain")}


def save(name, parts):
    out = folder() / name
    out.mkdir(parents=True, exist_ok=True)
    for k, x in parts.items():
        x.to_parquet(out / f"{k}.parquet", index=False)


def benign(proc):
    origin, n_src, counts = {}, 0, []
    for site, net, cap, tool, ev in v6t.all_streams(proc):
        if tool != "benign":
            continue
        late = cap == "wildcard"
        t0 = float(ev["ts"].min()) if late else origin.setdefault(site, float(ev["ts"].min()))
        n_src += 1
        parts = tables(ev["ts"] - t0, pd.factorize(ev["src"])[0] + 10_000 * n_src, ev["name"])      # sources and hours as in the v6 units
        for k in ("windows", "rhythm"):
            parts[k] = parts[k].assign(hour=parts[k]["hour"] + (100_000 if late else 0), site=site, net=net)
        save(f"benign_{n_src}", parts)
        counts.append({"stream": f"benign_{n_src}", "site": site, "capture": cap, "queries": len(ev), "names_in_windows": len(parts["names"]),
                       **{f"windows_{s}": int((parts["windows"]["length"] == s).sum()) for s in (60, *LENGTHS)}})
        print(counts[-1], flush=True)
        del ev, parts
        gc.collect()
    pd.DataFrame(counts).to_csv(OUT_DIR / "v7_counts.csv", index=False)


def recorded(proc):
    """(tool family, lab, capture, times from the first query, names) of the first 24 hours of every recorded tunnel."""
    from src.data.build_tunnel_windows import captures
    for lab, cap, tool, ev in captures(proc):
        if tool != "benign":
            yield tool, lab, cap, ev["ts"].to_numpy(float), ev["name"].to_numpy(object)
    for r in pd.read_csv(OUT_DIR / "blind_tu_files.csv").itertuples():
        if r.tool != "benign":
            ev = pd.read_parquet(proc / "tu_events" / f"{r.capture}.parquet")
            yield r.tool, "Tu", r.capture, ev["ts"].to_numpy(float), ev["name"].to_numpy(object)
    c = pd.read_csv(OUT_DIR / "blind_graphtunnel_counts.csv")
    for r in c[c["kept"] & (c["tool"] != "benign")].itertuples():
        ev = pd.read_parquet(proc / "graphtunnel" / f"{r.group.replace('/', '__')}.parquet")
        yield FAMILY.get(r.tool, r.tool), "GraphTunnel", r.group, ev["ts"].to_numpy(float), ev["name"].to_numpy(object)


def tunnel_events(proc, part):
    """(description, times from 0, full names) of every tunnel of one part."""
    k, seed = 0, REPLAY[part]
    for tool, lab, cap, ts, names in recorded(proc):
        o = np.argsort(ts, kind="stable")
        ts, names = ts[o] - ts[o[0]], names[o]
        day = ts < DAY * HOUR
        ts, names = ts[day], names[day]
        tag = {"tool": tool, "lab": lab, "capture": cap}
        yield {"set": "recorded", "cell": "recorded", **tag}, ts, names
        code, uniq = pd.factorize(names)
        suffix = split_name(uniq[0])[1]
        full = np.r_[uniq, np.array([f"{x}.{suffix}" if x else suffix for x in synthetic.ORDINARY], dtype=object)]
        for rate, gap in synthetic.GAPS.items():
            t, c = synthetic.mixed_replay(ts, code, gap, np.random.default_rng([seed, int(gap), k]))
            yield {"set": "slow tools", "cell": rate, **tag}, t, full[c]
        for rate in (4, 10):
            t, c = bursts.tool_burst(code, rate, np.random.default_rng([seed, rate, 10_000 + k]))
            yield {"set": "tool bursts", "cell": f"{rate} per min", **tag}, t, uniq[c]
        k += 1
    slow, fast = SEEDS[part]
    for cell, j, t, sub in adversary.tunnels(slow):
        yield {"set": "words, steady", "cell": cell["kind"], "rate": cell["rate"]}, t, np.array([f"{s}.t{j}.test" if s else f"t{j}.test" for s in sub], dtype=object)
    for cell, j, t, sub in bursts.word_bursts(fast):
        yield {"set": "word bursts", "cell": f"{cell['rate']} per min", "rate": f"{cell['minutes']} min, {cell['per_day']} a day"}, t, \
            np.array([f"{s}.b{j}.test" if s else f"b{j}.test" for s in sub], dtype=object)


def tunnels(proc, part):
    meta, ts, ids, names, units = [], [], [], [], []
    for i, (tag, t, q) in enumerate(tunnel_events(proc, part)):
        meta.append({"id": i, **tag, "queries": len(t), "names": len(pd.unique(q))})
        ts.append(t)
        ids.append(np.full(len(t), i))
        names.append(q)
        units.append(v6t.tunnel_units(t, pd.factorize(q)[0], 0.0).assign(id=i))
    ids = np.concatenate(ids)
    print(f"{part}: {len(meta):,} tunnels, {len(ids):,} queries", flush=True)
    parts = tables(np.concatenate(ts), ids, np.concatenate(names), np.zeros(len(ids), int))
    del ts, names, ids
    save(f"tunnels_{part}", {**{k: x.rename(columns={"src": "id"}) for k, x in parts.items()}, "meta": pd.DataFrame(meta), "units": pd.concat(units, ignore_index=True)})
    x = parts["windows"]
    print(x.groupby("length").size().to_dict(), f"{len(parts['names']):,} names in windows", flush=True)


if __name__ == "__main__":
    processed = ROOT / load_config()["paths"]["processed_dir"]
    benign(processed) if sys.argv[1] == "benign" else tunnels(processed, sys.argv[1])
