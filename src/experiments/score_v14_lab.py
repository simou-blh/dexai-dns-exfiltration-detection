"""Blind scoring of the corrected lab v2 capture with the FROZEN detectors, for v14 adoption rules 3 & 4
(docs/blind_test_protocol_v14.md; method fixed in docs/lab_v2_scoring_method_2026-12-22.md). Scored ONCE.

Per run, side by side, the v3+v6, v13 and v14 decision with the layer behind each, under two inputs:
  PRIMARY   per-run self-baseline (committed v1 method) -- the ONLY analysis that decides adoption.
  SECONDARY full capture as one time-ordered stream, every unit scored, no warmup mask -- reported,
            does not decide; runs whose decision changes vs PRIMARY are listed.
The query-type variant is which=tool = the leave-that-tool-out model (word runs judged words-held-out).
Detection = MALICIOUS; a run that reaches only REVIEW is NOT detected. The 6 NOT-MEASURED runs sent no
traffic and are excluded from both rules. Only counts/decisions are written; no query name, no address.

    python -I scripts/run_isolated.py src.experiments.score_v14_lab             # score v2 once
    python -I scripts/run_isolated.py src.experiments.score_v14_lab --validate  # reproduce v1 only
"""
import sys

import numpy as np
import pandas as pd

from src.data.build_lab_v2_events import load_events, load_runs
from src.data.inspect_quality import OUT_DIR, ROOT
from src.live.engine import detectors, registered_domain
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v8 import core
from src.v13 import core as v13core
from src.v13.final import FinalV13
from src.v14.final import FinalV14

LAB_OUT = ROOT / "lab" / "out"
PRIMARY_PATH = OUT_DIR / "v14_lab_v2_primary.csv"
SECONDARY_PATH = OUT_DIR / "v14_lab_v2_secondary.csv"
RULES_PATH = OUT_DIR / "v14_lab_v2_rules.csv"
BENIGN_PATH = OUT_DIR / "v14_lab_v2_benign.csv"
LAYER = {0: "v3", 1: "v6", 2: "qtype"}
BENIGN_DOMAINS = ("b1.test", "b2.test")


def _ids(ev):
    """Factorise src to small contiguous ids (FinalV13 merges u on this), keep the scored columns."""
    ev = ev.copy()
    ev["src"] = pd.factorize(ev["src"].to_numpy())[0]
    return ev[["ts", "src", "name", "qtype"]].sort_values("ts", kind="stable").reset_index(drop=True)


def _add_regdom(events):
    uniq = events["name"].unique()
    m = {n: registered_domain(n)[1] for n in uniq}
    return events.assign(regdom=events["name"].map(m))


def _score_stream(ev_ids, det, fv13, fv14, which, baseline):
    """One scoring pass: frozen v13 and v14 levels + decisions on an event frame already src-factorised."""
    t0 = float(ev_ids["ts"].min())
    u, L13, _, _ = fv13.levels(ev_ids, t0, det, which=which, baseline=baseline)
    u2, L14, _, _ = fv14.levels(ev_ids, t0, det, which=which, baseline=baseline)
    if not np.array_equal(u[["src", "name", "hour"]].to_numpy(), u2[["src", "name", "hour"]].to_numpy()):
        raise RuntimeError("v13 and v14 produced different units on the same input")
    return u, L13, L14, fv13.decide(L13), fv14.decide(L14)


def _reduce(dec, L, cols, unit_mask):
    """Run-level decision over masked units + the driving layer(s). dec from the frozen decide()."""
    sub = dec[unit_mask]
    if len(sub) == 0:
        return "NO UNIT", ""
    if (sub == core.MALICIOUS).any():
        want, name = core.ALERT, "MALICIOUS"
    elif (sub == core.REVIEW).any():
        want, name = core.WEAK, "REVIEW"
    else:
        return "BENIGN", ""
    drive = unit_mask & (dec == (core.MALICIOUS if name == "MALICIOUS" else core.REVIEW))
    layers = [LAYER[c] for c in cols if (L[drive, c] == want).any()]
    return name, "+".join(layers)


def _row(r, queries, outside, trip):
    v36, v13d, v14d = trip
    return {"run": r.run, "tool": r.tool, "mode": r.mode, "qtype": r.qtype, "kind": r.kind,
            "emulated": r.emulated, "which": ("-" if r.not_measured else r.tool), "queries": queries,
            "q_outside_window": outside,
            "v3+v6": v36[0], "v3+v6_layer": v36[1], "v13": v13d[0], "v13_layer": v13d[1],
            "v14": v14d[0], "v14_layer": v14d[1]}


def _norun(r, status):
    nd = (status, "")
    return _row(r, 0, 0, (nd, nd, nd))


def _trip(u, L13, L14, d13, d14, mask):
    return (_reduce(d13["v3+v6"], L13, [0, 1], mask),
            _reduce(d13["v13"], L13, [0, 1, 2], mask),
            _reduce(d14["v13"], L14, [0, 1, 2], mask))


# ----------------------------------------------------------------------------- PRIMARY (deciding)
def primary(events, runs, det, fv13, fv14):
    ev = _add_regdom(events[events["role"] == "infected"])
    rows = []
    for r in runs.itertuples():
        if r.not_measured:
            rows.append(_norun(r, "NOT MEASURED"))
            continue
        sel = ev[ev["regdom"] == r.domain]
        outside = int(((sel["ts"] < r.window_begin) | (sel["ts"] >= r.window_end)).sum())
        if len(sel) < v13core.MIN_Q:
            rows.append(_norun(r, f"no traffic ({len(sel)}q)"))
            continue
        u, L13, L14, d13, d14 = _score_stream(_ids(sel), det, fv13, fv14, r.tool,
                                               np.unique(((sel["ts"] - float(sel["ts"].min())) // HOUR).astype(int)))
        rows.append(_row(r, len(sel), outside, _trip(u, L13, L14, d13, d14, np.ones(len(u), bool))))
    return pd.DataFrame(rows)


def benign_primary(events, det, fv13, fv14):
    """Benign clients scored each alone, self-baseline (weak evidence FP). which='main' (benign is no tool)."""
    ev = _add_regdom(events[events["role"] == "benign"])
    out = []
    for src, g in ev.groupby("src"):
        if len(g) < v13core.MIN_Q:
            continue
        gi = _ids(g)
        base = np.unique(((gi["ts"] - float(gi["ts"].min())) // HOUR).astype(int))
        u, L13, L14, d13, d14 = _score_stream(gi, det, fv13, fv14, "main", base)
        for tag, dec in (("v3+v6", d13["v3+v6"]), ("v13", d13["v13"]), ("v14", d14["v13"])):
            out.append({"client": f"benign:{g['regdom'].iloc[0]}", "method": tag, "units": int(len(u)),
                        "malicious": int((dec == core.MALICIOUS).sum()), "review": int((dec == core.REVIEW).sum())})
    return pd.DataFrame(out)


# --------------------------------------------------------------------------- SECONDARY (reported only)
def secondary(events, runs, det, fv13, fv14):
    evi = _ids(events[events["role"].isin(["infected", "benign"])])
    t0 = float(evi["ts"].min())
    base = baseline_hours(np.unique(((evi["ts"] - t0) // HOUR).astype(int)))   # v6 learns level here; NO unit is masked out
    dom2tool = {r.domain: r.tool for r in runs.itertuples() if not r.not_measured}
    whichset = sorted({"main", *dom2tool.values()})
    u = L13m = L14m = None
    c13, c14 = {}, {}
    for w in whichset:
        uw, L13w, _, _ = fv13.levels(evi, t0, det, which=w, baseline=base)
        _, L14w, _, _ = fv14.levels(evi, t0, det, which=w, baseline=base)
        if u is None:
            u, L13m, L14m = uw, L13w.copy(), L14w.copy()
        elif not np.array_equal(uw[["src", "name", "hour"]].to_numpy(), u[["src", "name", "hour"]].to_numpy()):
            raise RuntimeError("unit set differs across which-variants in the full-stream pass")
        c13[w], c14[w] = L13w[:, 2], L14w[:, 2]
    unit_which = u["name"].map(lambda d: dom2tool.get(d, "main")).to_numpy()
    L13, L14 = L13m.copy(), L14m.copy()
    for w in whichset:
        sel = unit_which == w
        L13[sel, 2], L14[sel, 2] = c13[w][sel], c14[w][sel]
    d13, d14 = fv13.decide(L13), fv14.decide(L14)
    rows = []
    for r in runs.itertuples():
        if r.not_measured:
            rows.append(_norun(r, "NOT MEASURED"))
            continue
        mask = (u["name"] == r.domain).to_numpy()
        if not mask.any():
            rows.append(_norun(r, "no unit"))
            continue
        q = int(mask.sum())
        rows.append(_row(r, q, 0, _trip(u, L13, L14, d13, d14, mask)))
    ben = []
    for dom in BENIGN_DOMAINS:
        m = (u["name"] == dom).to_numpy()
        if not m.any():
            continue
        for tag, dec, Lx in (("v3+v6", d13["v3+v6"], L13), ("v13", d13["v13"], L13), ("v14", d14["v13"], L14)):
            ben.append({"client": f"benign:{dom}", "method": tag, "units": int(m.sum()),
                        "malicious": int((dec[m] == core.MALICIOUS).sum()), "review": int((dec[m] == core.REVIEW).sum())})
    return pd.DataFrame(rows), pd.DataFrame(ben)


# ------------------------------------------------------------------------------------- RULES & REPORT
def adoption_rules(prim):
    m = prim[~prim["v14"].isin(["NOT MEASURED"]) & ~prim["v14"].str.startswith("no traffic")].copy()
    wtxt = m[m["kind"] == "word_txt"]
    r3_det = int((wtxt["v14"] == "MALICIOUS").sum())
    r3_n = int(len(wtxt))
    v36_mal = m[m["v3+v6"] == "MALICIOUS"]
    lost = v36_mal[v36_mal["v14"] != "MALICIOUS"]
    a_only = m[m["kind"] == "word_a"]
    rows = [
        {"rule": "3 word-TXT MALICIOUS >= 80%", "value": f"{r3_det}/{r3_n} v14 MALICIOUS",
         "target": ">= 10 of 12", "result": "MET" if (r3_n and r3_det / r3_n >= 0.8 and r3_n == 12) else "MISSED"},
        {"rule": "4 no v3+v6 MALICIOUS lost by v14", "value": f"{len(lost)} lost (v3+v6 MALICIOUS on {len(v36_mal)} runs)",
         "target": "0 lost", "result": "MET" if len(lost) == 0 else "MISSED"},
    ]
    return pd.DataFrame(rows), wtxt, lost, a_only, v36_mal


def _changes(prim, sec):
    p = prim.set_index("run"); s = sec.set_index("run")
    out = []
    for run in p.index:
        if run not in s.index:
            continue
        for col in ("v3+v6", "v13", "v14"):
            if p.loc[run, col] != s.loc[run, col]:
                out.append({"run": run, "tool": p.loc[run, "tool"], "mode": p.loc[run, "mode"],
                            "method": col, "primary": p.loc[run, col], "secondary": s.loc[run, col]})
    return pd.DataFrame(out)


def main_score():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if PRIMARY_PATH.exists():
        raise SystemExit("the lab v2 capture has already been scored; it is scored once")
    events = load_events(LAB_OUT / "collector.csv")
    runs = load_runs(LAB_OUT / "manifest.jsonl")
    det, fv13, fv14 = detectors(), FinalV13(), FinalV14()
    print("detectors + v13 + v14 loaded (frozen); scoring once\n", flush=True)
    show = ["run", "tool", "mode", "qtype", "kind", "queries", "v3+v6", "v3+v6_layer", "v13", "v13_layer", "v14", "v14_layer"]

    # ---- PRIMARY analysis (DECIDING): complete it and persist its tables BEFORE secondary begins ----
    prim = primary(events, runs, det, fv13, fv14)
    ben = benign_primary(events, det, fv13, fv14)
    rules, wtxt, lost, a_only, v36mal = adoption_rules(prim)
    prim.to_csv(PRIMARY_PATH, index=False)
    ben.to_csv(BENIGN_PATH, index=False)
    rules.to_csv(RULES_PATH, index=False)
    print("== PRIMARY (per-run self-baseline; DECIDING) ==")
    print(prim[show].to_string(index=False), flush=True)
    print("\n== benign (PRIMARY, per client self-baseline; weak evidence) ==")
    print(ben.to_string(index=False) if len(ben) else "(no benign units)", flush=True)
    print("\n== adoption rules 3 & 4 (PRIMARY) ==")
    print(rules.to_string(index=False), flush=True)
    print(f"\nA-only word runs (separate, outside the rules): v14 MALICIOUS {int((a_only['v14']=='MALICIOUS').sum())}/{len(a_only)}", flush=True)
    print(f"wrote {PRIMARY_PATH.name}, {BENIGN_PATH.name}, {RULES_PATH.name}", flush=True)

    # ---- SECONDARY analysis (reported only): computed after, persisted when complete ----
    sec, sec_ben = secondary(events, runs, det, fv13, fv14)
    sec.to_csv(SECONDARY_PATH, index=False)
    changes = _changes(prim, sec)
    print("\n== SECONDARY (full stream, every unit, no warmup mask; reported only) ==")
    print(sec[show].to_string(index=False), flush=True)
    print("\n== runs whose decision CHANGES primary -> secondary ==")
    print(changes.to_string(index=False) if len(changes) else "(none)", flush=True)
    print(f"wrote {SECONDARY_PATH.name}")


# -------------------------------------------------------------------- VALIDATION: reproduce v1 exactly
def validate_v1():
    """Run the SAME scoring core on the OLD v1 lab data (even runs, which=tool) and reproduce the
    committed results/tables/v13_lab_detection.csv v13 column exactly. Also assert v14 MALICIOUS == v13."""
    from src.data.build_lab_events import lab_dir, load_log, load_manifest
    det, fv13, fv14 = detectors(), FinalV13(), FinalV14()
    d = load_log(lab_dir() / "collector.csv")
    man = load_manifest(lab_dir() / "manifest.jsonl")
    inf = d[d["role"] == "infected"].rename(columns={"src_id": "src"})
    out = []
    for r in man.itertuples():
        if r.run % 2 != 0:
            continue
        sel = inf[(inf["ts"] >= r.window_begin) & (inf["ts"] < r.window_end)][["ts", "src", "name", "qtype"]]
        if len(sel) < v13core.MIN_Q:
            continue
        gi = _ids(sel)
        base = np.unique(((gi["ts"] - float(gi["ts"].min())) // HOUR).astype(int))
        u, L13, L14, d13, d14 = _score_stream(gi, det, fv13, fv14, r.tool, base)
        out.append({"run": r.run, "tool": r.tool,
                    "v13": int((d13["v13"] == core.MALICIOUS).any()),
                    "v14": int((d14["v13"] == core.MALICIOUS).any())})
    t = pd.DataFrame(out)
    got = t.groupby("tool")[["v13"]].mean().round(6)
    want = pd.read_csv(OUT_DIR / "v13_lab_detection.csv", index_col=0)[["v13"]].round(6)
    want = want.reindex(got.index)
    print("reproduced v13 lab detection (even runs):\n", got.to_string(), flush=True)
    print("\ncommitted v13_lab_detection.csv (v13):\n", want.to_string(), flush=True)
    ok_v13 = got["v13"].equals(want["v13"])
    ok_v14 = bool((t["v14"] == t["v13"]).all())
    print(f"\nv13 reproduction exact: {ok_v13}; v14 MALICIOUS == v13 on every even run: {ok_v14}")
    if not (ok_v13 and ok_v14):
        raise SystemExit("v1 reproduction MISMATCH -- stop; the harness does not reproduce committed decisions")
    print("VALIDATION OK")
    return True


def main():
    if "--validate" in sys.argv:
        validate_v1()
    else:
        main_score()


if __name__ == "__main__":
    main()
