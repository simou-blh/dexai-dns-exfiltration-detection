"""Background scorer: reads data/live/<label>/ and writes the decisions next to it. It captures nothing and sends nothing.

The first 24 recorded hours are the baseline of v6 (Patient): until they are complete only v3 (Rapide)
decides, and the status is marked "learning". Then the limits are kept in baseline.json. Once the baseline
is complete the full Gardien DEXAI (v14) is scored too -- so the Déguisement layer runs when the log has
the query type -- and its per-detector verdict is stored for the dashboard scene. Decisions cover the last
72 hours.

    python -m src.live.watch <label> [--every 60] [--once]
"""
import argparse
import logging
import json
import time
from datetime import datetime, timezone

import numpy as np

from dashboard import names, verdict                    # the v14 verdict (Gardien DEXAI); light, pulls no Streamlit
from src.data.build_v6_tables import benign_units
from src.live import engine, log
from src.live.reader import clean
from src.v4.longwin import HOUR
from src.v6 import core

BASE_HOURS, KEEP_HOURS = 24, 72
NOW_HOURS = 1                     # the scene shows decisions whose window ended in the last hour before the last query


def by_detector(rows):
    """{detector: {decision: count}} of engine rows."""
    return {k: g["decision"].value_counts().to_dict() for k, g in rows.groupby("detector")} if len(rows) else {}


def v14_model():
    """The frozen final system v14, or None when its weights are not on this computer."""
    try:
        from src.v14.final import FinalV14
        return FinalV14()
    except (FileNotFoundError, SystemExit):
        return None


def write(path, data):
    part = path.with_suffix(".part")
    part.write_text(json.dumps(data), encoding="utf-8")
    for wait in (0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 0):              # a reader never sees half a file
        try:
            part.replace(path)
            return
        except PermissionError:                                   # Windows: the dashboard is reading the file right now
            if not wait:
                raise
            time.sleep(wait)


def learn(d, ev):
    """Limits of v6 from the first 24 recorded hours, made once when the 25th has begun; and the hours recorded so far."""
    f = d / "baseline.json"
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8")), BASE_HOURS
    t0 = float(ev["ts"].min())
    hour = ((ev["ts"] - t0) // HOUR).astype(int)
    hours = np.unique(hour)
    if len(hours) <= BASE_HOURS:
        return None, len(hours)
    u, _ = benign_units(ev[hour.isin(hours[:BASE_HOURS])].assign(src=0), t0)
    b = {"t0": t0, "until": int(hours[BASE_HOURS - 1]) + 1, "level": core.limits(u) if len(u) else dict(core.FLOOR)}
    write(f, b)
    return b, BASE_HOURS


def run_once(d, det, fv14=None, dedupe=True):
    """Score the log of one source, write decisions.json and status.json, and return the status.

    v3 (Rapide) decides from the first query. v6 (Patient) decides only once its 24 h baseline is complete;
    until then the status is "learning". When the baseline is complete and the frozen v14 is available, the
    full Gardien DEXAI is scored too (verdict.score): its per-detector levels drive the dashboard scene and
    its Déguisement units become incidents. The Déguisement layer stays off while the log has no query type.
    dedupe=False for the client logs of a central DNS server (one line per query, see src.live.server)."""
    ev = clean(log.read(d, dedupe).assign(src=d.name))
    status = {"scored_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "queries": len(ev), "baseline_hours": 0,
              "baseline_needed": BASE_HOURS, "learning": len(ev) > 0, "decisions": {}, "per_detector": {}, "v14": None}
    found = {}
    if len(ev):
        base, status["baseline_hours"] = learn(d, ev)
        status["learning"] = base is None                                   # v6 baseline not complete yet
        t0 = base["t0"] if base else float(ev["ts"].min())
        first = max(0, int((ev["ts"].max() - t0) // HOUR) - KEEP_HOURS)
        ev = ev[ev["ts"] >= t0 + first * HOUR].reset_index(drop=True)
        if base:
            rows, shap, info = engine.score(ev, det, t0, base["level"], max(base["until"], first))
        else:
            rows, shap, info = engine.score(ev, det, t0, learn=True)
        found = {"rows": json.loads(rows.to_json(orient="records")), "name_shap": json.loads(shap[0].to_json(orient="index")),
                 "volume_shap": json.loads(shap[1].to_json(orient="index")), "info": info}
        now_h = (float(ev["ts"].max()) - t0) / HOUR                         # the last query, in hours of this log
        recent = rows[rows["end"].astype(float) >= now_h - NOW_HOURS] if len(rows) else rows
        status |= {"t0": t0, "last_query": float(ev["ts"].max()), "decisions": rows["decision"].value_counts().to_dict(),
                   "per_detector": by_detector(rows), "v6": info["v6"],
                   # the scene shows the state NOW (decisions of the last hour); the pages keep the whole window
                   "now": {"hours": NOW_HOURS, "per_detector": by_detector(recent), "v14": None}}
        if fv14 is not None and base is not None:                           # the full Gardien DEXAI, once the baseline is ready
            try:
                units, v14info = verdict.score(ev, det, fv14)
                shift = (float(ev["ts"].min()) - t0) / HOUR                 # v14 counts hours from the window start; the pages from t0
                units = units.assign(hour=units["hour"] + shift)
                status["v14"] = v14info
                status["now"]["v14"] = verdict.info_of(units[units["hour"] + 1 >= now_h - NOW_HOURS], v14info["qtype_active"])
                deg = units[units[names.DEGUISEMENT] != "—"]                # units where Déguisement is doute/alerte -> incidents
                found["deg_units"] = json.loads(deg[["host", "domain", "hour", names.DEGUISEMENT]].to_json(orient="records"))
                found["v14_units"] = json.loads(units[["domain", "hour", names.RAPIDE, names.DEGUISEMENT, names.PATIENT,
                                                       "decision"]].to_json(orient="records"))   # every v14 unit, as decided
            except Exception:                                              # never let the scene break the scorer
                logging.getLogger(__name__).warning("Gardien DEXAI (v14) could not score this log", exc_info=True)
                status["v14"] = None
    write(d / "decisions.json", found)
    write(d / "status.json", status)
    return status


def main():
    p = argparse.ArgumentParser()
    p.add_argument("label")
    p.add_argument("--every", type=int, default=60)
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    d, det, seen = log.folder(a.label), engine.detectors(), None
    fv14 = v14_model()
    if fv14 is None:
        print("Note: the final system v14 is not on this computer; scoring v3 and v6 only (Déguisement off).", flush=True)
    d.mkdir(parents=True, exist_ok=True)
    print("Scoring", a.label, "- Ctrl+C ends it", flush=True)
    while True:
        state = [(f.name, f.stat().st_size) for f in log.files(d)]
        if state != seen:
            s = run_once(d, det, fv14)
            print(s["scored_at"], s["queries"], "queries", s["decisions"], flush=True)
            seen = state
        if a.once:
            return
        time.sleep(max(a.every, 10))


if __name__ == "__main__":
    main()
