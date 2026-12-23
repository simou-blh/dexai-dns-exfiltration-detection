"""The final system v14 as a verdict, for the dashboard.

The live monitor used to show v3 OR v6 (their union). v14 is more than that union: it adds
the raw-name scope filter and the v6 plain-uniqueness floor (which can *lower* a v6 alert),
and the query-type layer (which can *add* a detection). This module calls the FROZEN v14
(src.v14.final.FinalV14) so the dashboard shows the real v14 decision -- Gardien DEXAI --
on the same events, exactly as the committed offline scorer does
(src/experiments/score_v14_lab.py, _score_stream): same src factorisation, same baseline,
same which="main" general model, same frozen decide(). Nothing here is fitted or tuned.

The three layers, in the order they watch: Rapide (v3, each minute), Déguisement (query-type,
every 10 minutes), Patient (v6, over hours). Déguisement needs the query type; when the
traffic carries none it is inactive and Gardien DEXAI decides with Rapide and Patient only.
"""
import numpy as np
import pandas as pd

from dashboard import names
from src.v4.longwin import HOUR
from src.v5.core import baseline_hours
from src.v8 import core as v8core

PLACEHOLDER_QTYPE = "A"                  # a plain record type, so qshares runs when there is no query type
COLS = {names.RAPIDE: 0, names.PATIENT: 1, names.DEGUISEMENT: 2}   # column of each layer in v14's L
LEVEL_WORD = {v8core.NO: "—", v8core.WEAK: "doute", v8core.ALERT: "alerte"}
# the full-system v14 decision is the "v13" key of decide() (columns 0,1,2); see src/v13/final.py METHODS
SYSTEM = "v13"


def has_qtype(ev):
    """True when the events carry a usable query type. The live feed has none; a PCAP does."""
    if "qtype" not in ev.columns:
        return False
    q = ev["qtype"].astype(str).str.strip()
    return bool((q != "").any())


def baseline_of(ev, t0):
    """The v6 baseline hours for these events, exactly as the offline scorer computes them."""
    return baseline_hours(np.unique(((ev["ts"].to_numpy(float) - t0) // HOUR).astype(int)))


def score(ev, det, fv14, which="main"):
    """Per-unit v14 decisions for events (ts, src, name[, qtype]).

    Returns (units, info). `units` is a frame with host, domain, hour, one column per layer
    (Rapide/Patient/Déguisement, each "—"/"doute"/"alerte") and `decision` (the Gardien DEXAI
    verdict: BENIGN/REVIEW/MALICIOUS). `info` says which layers are active and gives the counts.
    """
    active = has_qtype(ev)
    ev = ev.reset_index(drop=True)
    if "qtype" not in ev.columns or not active:
        ev = ev.assign(qtype=PLACEHOLDER_QTYPE)                    # lets qshares run; Déguisement is forced off below
    ev = ev.sort_values("ts", kind="stable").reset_index(drop=True)   # factorise on ts-sorted events, as the offline scorer does
    codes, hosts = pd.factorize(ev["src"])
    evf = ev.assign(src=codes)
    t0 = float(evf["ts"].min())
    base = baseline_of(evf, t0)
    if len(base) == 0:
        # Patient (v6) needs a clean baseline of hours; the frozen live engine reports "no baseline yet"
        # for a stream under two hours. v14 cannot score such a stream, so we say so rather than crash
        # inside the frozen v6 limit (np.quantile on an empty baseline). Callers fall back to engine.score.
        raise ValueError("Gardien DEXAI needs at least two hours of traffic for its Patient layer (no baseline).")
    u, L, _, _ = fv14.levels(evf, t0, det, which=which, baseline=base)
    L = np.asarray(L).copy()
    if not active:
        L[:, COLS[names.DEGUISEMENT]] = v8core.NO                  # inactive: type de requête absent
    decision = v8core.decide(L[:, [0, 1, 2]])
    out = pd.DataFrame({
        "host": hosts[u["src"].to_numpy(int)],
        "domain": u["name"].to_numpy(),
        "hour": u["hour"].to_numpy(float),
        names.RAPIDE: [LEVEL_WORD[v] for v in L[:, COLS[names.RAPIDE]]],
        names.DEGUISEMENT: [LEVEL_WORD[v] for v in L[:, COLS[names.DEGUISEMENT]]],
        names.PATIENT: [LEVEL_WORD[v] for v in L[:, COLS[names.PATIENT]]],
        "decision": decision,
    })
    return out, info_of(out, active)


def info_of(units, active):
    """The verdict summary of some units (all of them, or only the recent ones): which layers are active,
    the decision counts, each detector's highest level as a word, and which detector reached an alert."""
    counts = units["decision"].value_counts().to_dict() if len(units) else {}

    def top(layer):
        col = units[layer] if len(units) else pd.Series([], dtype=str)
        return "alerte" if (col == "alerte").any() else "doute" if (col == "doute").any() else "—"

    tops = {n: top(n) for n in (names.RAPIDE, names.DEGUISEMENT, names.PATIENT)}
    return {
        "qtype_active": active,
        "units": len(units),
        "MALICIOUS": int(counts.get(v8core.MALICIOUS, 0)),
        "REVIEW": int(counts.get(v8core.REVIEW, 0)),
        "BENIGN": int(counts.get(v8core.BENIGN, 0)),
        "decision": v8core.MALICIOUS if counts.get(v8core.MALICIOUS, 0) else v8core.REVIEW if counts.get(v8core.REVIEW, 0) else v8core.BENIGN if len(units) else None,
        # per detector: its highest level in these units, as a word (Déguisement is NO when inactive)
        "level": tops,
        # which detector reached ALERT (MALICIOUS) on at least one unit, by user-facing name
        "fired": {n: t == "alerte" for n, t in tops.items()},
    }


def state(info):
    """The scene/badge state from a v14 verdict: ATTACK > REVIEW > SAFE > NONE."""
    if info.get("MALICIOUS", 0):
        return "ATTACK"
    if info.get("REVIEW", 0):
        return "REVIEW"
    return "SAFE" if info.get("units", 0) else "NONE"
