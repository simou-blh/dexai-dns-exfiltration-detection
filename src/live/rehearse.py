"""A rehearsal of the live path, with made-up traffic. Nothing is captured and nothing is sent.

It writes synthetic DNS questions (time, name, query type; reserved .test names, RFC 6761) chunk after
chunk into a THROW-AWAY live log, exactly as scripts/live_capture.ps1 does through src.live.log, and after
each chunk lets the real scorer (src.live.watch.run_once, frozen v3 / v6 / v14) decide. At each checkpoint
it prints what the dashboard scene shows (the same monitor.live_scene the page calls) and can hold there,
so that a dashboard started with `-- --live-root <root>` shows that moment. It refuses to write into the
real data/live folder.

    python -m src.live.rehearse <empty folder> [--hold 30] [--until <checkpoint>]

The timeline (simulated clock, compressed; one live source, so every query belongs to the source):
  0-25 h   ordinary traffic: learning (Patient learns its 24 h baseline), then normal
  26 h     Rapide alone: 5 minutes of encoded names over A
  29 h     Déguisement alone: one hour of ordinary words over TXT
  32-41 h  Patient alone: a few never-seen names each hour, for nine hours
  44-53 h  all three at once
  then     quiet again: the scene must come back to normal
The engine has the last word: the printed table is what it decided, not what each attack was built for.
"""
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from src.live import engine, log, watch
from src.v4.longwin import HOUR

LABEL = "rehearsal"
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()
PCS = ["pc-compta-01", "pc-rh-02", "pc-dev-03", "pc-accueil-04", "pc-labo-05"]   # only to vary the ordinary names
BENIGN_NAMES = ["www", "mail", "cdn", "api", "update", "ntp", "vpn", "intra"]
BENIGN_DOMS = ["portail.test", "intranet.test", "service.test"]
WORDS = ("river stone maple cloud paper green table light north winter garden silver bridge candle forest "
         "copper meadow harbor ember willow pebble lantern meadow cedar").split()
B32 = list("abcdefghijklmnopqrstuvwxyz234567")


def b32(rng, n):
    return "".join(rng.choice(B32, n))


def normal(rng, h):
    """One hour of ordinary questions (A records), as several PCs would send them."""
    return [(h * HOUR + m * 60 + int(rng.integers(0, 50)), f"{n}.{rng.choice(BENIGN_DOMS)}", "A")
            for m in range(0, 60, 6) for _ in PCS for n in rng.choice(BENIGN_NAMES, 3, replace=False)]


def rapide(rng, h):
    """5 minutes of dense encoded names over A: a fast tunnel. Only the name shape is abnormal."""
    return [(h * HOUR + m * 60 + k, f"{b32(rng, 30)}.{b32(rng, 20)}.c2.test", "A") for m in range(5) for k in range(20)]


def deguisement(rng, h):
    """One hour of a few ordinary words over TXT: the record-type mix shifts, the names look ordinary."""
    fixed = [f"{WORDS[i]}-{WORDS[i + 1]}.words.test" for i in range(0, 16, 2)]
    return [(h * HOUR + m * 60 + k, str(rng.choice(fixed)), "TXT") for m in range(0, 60, 5) for k in range(6)]


def patient(rng, h):
    """A slow tunnel: eight never-seen names in one hour."""
    return [(h * HOUR + 120 + k * 7, f"{b32(rng, 22)}.slow.test", "A") for k in range(8)]


# hour -> the attacks added to the ordinary traffic of that hour
PLAN = {26: [rapide], 29: [deguisement], **{h: [patient] for h in range(32, 41)},
        **{h: [patient] for h in range(44, 53)}, 50: [patient, rapide, deguisement]}
# checkpoint -> (simulated hour reached, minutes into it, what it was built to show)
CHECKS = {
    "learning": (1, 30, "apprentissage en cours"),
    "normal": (25, 30, "normal, baseline complete"),
    "rapide": (26, 10, "Rapide alone"),
    "after-rapide": (28, 30, "back to normal"),
    "deguisement": (29, 60, "Déguisement alone"),
    "after-deguisement": (31, 30, "back to normal"),
    "patient-review": (35, 30, "Patient, first hours: à vérifier"),
    "patient": (37, 30, "Patient alone"),
    "after-patient": (43, 30, "back to normal"),
    "all": (50, 60, "all three at once"),
    "after-all": (55, 30, "back to normal"),
}


def chunks(seed=0):
    """(end of chunk in seconds, rows) in time order: 10-minute chunks, like a capture that hands over its
    questions every few minutes. An attack hour is cut at the checkpoint minutes too."""
    rng = np.random.default_rng(seed)
    last = max(h for h, _, _ in CHECKS.values()) + 1
    for h in range(last):
        rows = normal(rng, h) + [r for gen in PLAN.get(h, []) for r in gen(rng, h)]
        rows.sort()
        cuts = sorted({*range(10, 61, 10), *(m for hh, m, _ in CHECKS.values() if hh == h)})
        lo = 0
        for m in cuts:
            end = h * HOUR + m * 60
            part = [r for r in rows if lo <= r[0] < end]
            lo = end
            yield end, part


def scene(d):
    """What the dashboard scene shows for this log: (state, {detector: level}, the badge note)."""
    from dashboard import background, monitor     # Streamlit is imported here only, for the exact page logic
    counts, where, dets = monitor.live_scene(json.loads((d / "status.json").read_text(encoding="utf-8")), LABEL)
    return background.state_of(counts), {x["name"]: x["level"] for x in dets}, where


def run(root, hold=0.0, until=None, out=print):
    root = Path(root).resolve()
    real = (log.ROOT / "data" / "live").resolve()
    if root == real or real in root.parents or root in real.parents:
        raise SystemExit("refused: the rehearsal never writes into the real data/live folder")
    d = log.folder(LABEL, root)
    d.mkdir(parents=True, exist_ok=True)
    for f in [*log.files(d), *(d / n for n in ("status.json", "decisions.json", "baseline.json"))]:
        f.unlink(missing_ok=True)                   # a rehearsal always starts from an empty log; only its own files
    det, fv14 = engine.detectors(), watch.v14_model()
    at = {(h * HOUR + m * 60): name for name, (h, m, _) in CHECKS.items()}
    table = []
    for end, rows in chunks():
        if rows:
            log.append([(T0 + t, n, q) for t, n, q in rows], d, datetime.fromtimestamp(T0 + end, timezone.utc))
        status = watch.run_once(d, det, fv14)
        name = at.get(end)
        if name is None:
            continue
        state, levels, where = scene(d)
        row = {"checkpoint": name, "hour": round(end / HOUR, 2), "built for": CHECKS[name][2], "scene": state, **levels,
               "learning": status["learning"], "queries": status["queries"]}
        table.append(row)
        out(json.dumps(row, ensure_ascii=False))
        (root / "checkpoint.json").write_text(json.dumps(row, ensure_ascii=False), encoding="utf-8")
        if hold:
            time.sleep(hold)
        if name == until:
            break
    return table


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("root", help="an empty throw-away folder; never data/live")
    p.add_argument("--hold", type=float, default=0, help="seconds to wait at each checkpoint, so a dashboard can show it")
    p.add_argument("--until", choices=list(CHECKS), help="stop at this checkpoint")
    a = p.parse_args()
    run(a.root, a.hold, a.until)


if __name__ == "__main__":
    main()
