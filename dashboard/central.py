"""The "Serveur DNS central" source: every PC seen in a central DNS server's query log, each judged on its own
by the same scorer as a "Ce poste" source (src.live.server). This module only reads the files that scorer
writes; it decides nothing. The state of a PC is the same monitor.live_scene the "Ce poste" source uses."""
import json
from pathlib import Path

from dashboard import background, monitor
from src.live import server

RANK = {"ATTACK": 0, "REVIEW": 1, "LEARNING": 2, "SAFE": 3, "NONE": 4}


def _json(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def name(pc):
    """How a PC is named on the pages: its address first, so a person can find it, then its folder label."""
    return f"{pc['address']} ({pc['label']})"


def read(label):
    """(server status, PCs worst first). A PC: label, address, status, state, counts, where, detectors."""
    d = server.folder(label)
    s = _json(d / "status.json")
    if s is None:
        return None, []
    pcs = []
    for c in s.get("clients", []):
        st8 = _json(server.poste(d, c["label"]) / "status.json")
        if st8 is None:                                   # read from the log, not scored yet
            pcs.append({**c, "status": None, "state": "NONE", "counts": None, "detectors": monitor.inactive()})
            continue
        counts, _, dets = monitor.live_scene(st8, c["label"])
        pcs.append({**c, "status": st8, "state": background.state_of(counts), "counts": counts, "detectors": dets})
    pcs.sort(key=lambda p: (RANK[p["state"]], p["label"]))
    return s, pcs


def overall(pcs):
    """The state of the whole network: an attack on one PC is an attack; it is "learning" only while every
    PC still learns (a PC that joins later must not hide the others, which are already judged)."""
    states = {p["state"] for p in pcs}
    for s in ("ATTACK", "REVIEW", "SAFE", "LEARNING"):
        if s in states:
            return s
    return "NONE"


def shown_pc(pcs):
    """The PC the scene shows: the first one whose state is the state of the network."""
    want = overall(pcs)
    return next((p for p in pcs if p["state"] == want), pcs[0] if pcs else None)


def scene(label):
    """(counts, where, detectors) for the scene behind the pages."""
    if label is None:
        return None, "pas de serveur central lu", monitor.inactive()
    _, pcs = read(label)
    pc = shown_pc(pcs)
    if pc is None or pc["status"] is None:
        return None, f"serveur {label} · pas encore analysé", monitor.inactive()
    _, where, _ = monitor.live_scene(pc["status"], pc["label"])
    return pc["counts"], f"serveur {label} · {name(pc)} · {where.split(' · ')[-1]}", pc["detectors"]


def live(label, pc):
    """(status, view) of one PC, exactly as a "Ce poste" source is read (monitor.live)."""
    return monitor.live(pc["label"], server.poste(server.folder(label), pc["label"]),
                        f"DNS names and times of {name(pc)}, one PC of the central server {label}. The address only names the group; "
                        "it is never a model feature.")


def chosen():
    """The server label the pages look at: the one picked, else the first."""
    import streamlit as st
    labels = server.labels()
    kept = st.session_state.get("server_label")
    return kept if kept in labels else (labels[0] if labels else None)
