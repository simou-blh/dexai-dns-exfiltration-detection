"""The animated DNS scene behind every page, its state badge, its legend, and the DEMO switch.

Left to right, the scene tells the real story: the PCs send DNS, it crosses the network's
ordinary FIREWALL (which lets DNS through and never blocks or detects), then it passes the
three detectors of the final system -- the GARDIEN DEXAI frame: Rapide (each minute),
Déguisement (every 10 minutes), Patient (over hours) -- and reaches the Internet, or an
attacker when an attack is detected. Only a detector that really fired lights up red.
Déguisement is grey (inactive) when the traffic carries no query type.

The state follows the real decisions of the traffic chosen on Live Monitor or Alerts & Hosts:
any MALICIOUS -> UNDER ATTACK, otherwise any REVIEW -> REVIEW NEEDED, otherwise SAFE. Without a
single decision the badge says so: no data is not the same as safe.
"""
import logging
from pathlib import Path

import streamlit as st

from dashboard import monitor, names, ui

TITLES = {"ATTACK": "▲ ATTAQUE DÉTECTÉE", "REVIEW": "◆ À VÉRIFIER", "SAFE": "● NORMAL", "LEARNING": "⏳ APPRENTISSAGE EN COURS", "NONE": "○ AUCUNE DÉCISION"}
VERDICT = {"ATTACK": "attaque détectée", "REVIEW": "à vérifier", "SAFE": "normal", "LEARNING": "apprentissage en cours", "NONE": "rien scoré"}
DEMO = {"Safe": "SAFE", "Attack": "ATTACK", "Review": "REVIEW"}
# which detectors a DEMO view lights: a presentation only, and the demo has no query type, so Déguisement is inactive (grey)
DEMO_LEVEL = {"SAFE": "idle", "ATTACK": "red", "REVIEW": "amber"}
COLOURS = {"blue": ui.CYAN, "aqua": "#7fd3e3", "red": ui.STATUS["MALICIOUS"], "amber": ui.STATUS["REVIEW"], "orange": ui.ORANGE,
           "grey": "#737d8c", "ink": ui.INK, "muted": ui.MUTED, "surface": ui.SURFACE}   # blue: queries, aqua: answers, orange: the ordinary firewall, grey: inactive

_scene = st.components.v2.component("dexai_network_background", html="<span hidden></span>",
                                    js=(Path(__file__).parent / "assets" / "network_bg.js").read_text(encoding="utf-8"))
_panel = st.components.v2.component("dexai_scene_panel", html="<span hidden></span>",
                                   js=(Path(__file__).parent / "assets" / "scene_panel.js").read_text(encoding="utf-8"))


def state_of(counts):
    """counts: {decision: number} of the traffic shown, or None."""
    counts = counts or {}
    if counts.get("LEARNING"):
        return "LEARNING"                                  # baseline not complete: not normal, still learning
    if counts.get("MALICIOUS", 0):
        return "ATTACK"
    if counts.get("REVIEW", 0):
        return "REVIEW"
    return "SAFE" if sum(counts.values()) else "NONE"


def current():
    """(counts, name, detectors) of the traffic shown. The scene is decoration: if the lookup fails,
    it shows NO DECISIONS YET and the reason goes to the console only."""
    try:
        return monitor.latest()
    except Exception:
        logging.getLogger(__name__).warning("The background state could not be read. If the code has changed, restart the dashboard.", exc_info=True)
        return None, "state not available", None


def demo_detectors(state):
    """The three detectors for a DEMO view. Déguisement stays grey: the demo has no query type."""
    lvl = DEMO_LEVEL[state]
    return [{"name": names.RAPIDE, "sub": names.WINDOWS[names.RAPIDE], "level": lvl},
            {"name": names.DEGUISEMENT, "sub": names.WINDOWS[names.DEGUISEMENT], "level": "grey"},
            {"name": names.PATIENT, "sub": names.WINDOWS[names.PATIENT], "level": lvl}]


def message(demo, counts, where, detectors=None):
    """Everything the scene and its badge show. A DEMO view always says that it is one."""
    if demo in DEMO:
        s = DEMO[demo]
        dets = demo_detectors(s)
        return {"state": s, "verdict": VERDICT[s], "demo": True, "attacker": s == "ATTACK", "detectors": dets,
                "title": f"DEMO: {TITLES[s]}", "note": "presentation view, not real decisions"}
    s = state_of(counts)
    note = {"ATTACK": "alert raised, nothing blocked", "REVIEW": "unsure, not an alert", "SAFE": "no alert",
            "LEARNING": "baseline en cours · Rapide décide déjà", "NONE": "nothing scored"}[s]
    return {"state": s, "verdict": VERDICT[s], "demo": False, "attacker": s == "ATTACK",
            "detectors": detectors or demo_detectors("SAFE"), "title": TITLES[s], "note": f"{note} · {where}"}


def scene_data(v):
    """The data for the large Simulation panel, from a scored scenario view `v` (or None for an idle, normal scene)."""
    counts = monitor.scene_counts(v) if v else None   # the real v14 verdict when present, so the state matches the lit detectors
    s = state_of(counts)
    dets = monitor.scene_detectors(v) if v else monitor.scene_detectors(None)
    # the compact panel shows each detector's short watch window, not the long one-line job (which overflows)
    dets = [{**d, "sub": names.WINDOWS.get(d["name"], d["sub"])} for d in dets]
    return {"state": s, "verdict": VERDICT[s], "attacker": s == "ATTACK", "colours": COLOURS, "detectors": dets}


def panel_state(counts, dets, key="home-scene", height=380):
    """The large in-flow scene from the state the background shows (monitor.latest()), for the Accueil page."""
    s = state_of(counts)
    dets = [{**d, "sub": names.WINDOWS.get(d["name"], d["sub"])} for d in (dets or monitor.scene_detectors(None))]
    _panel(data={"state": s, "verdict": VERDICT[s], "attacker": s == "ATTACK", "colours": COLOURS, "detectors": dets}, key=key, height=height)


def panel(v, height=380):
    """A large, in-flow version of the scene, for the Simulation page: the audience plainly sees the PCs,
    the ordinary FIREWALL, the three detectors of the GARDIEN DEXAI frame, and the path to the attacker.
    It reflects the real decision of the scenario in `v`; it reads nothing and decides nothing."""
    _panel(data=scene_data(v), key="scene-panel", height=height)


def switch():
    """The sidebar control."""
    pick = st.segmented_control("DEMO background", ["Off", *DEMO], default="Off", required=True, key="demo_state", width="stretch",
                                help="For presentations. It changes only the background and its badge, never a decision or a number on a page.")
    if pick in DEMO:
        st.caption("DEMO is on: the background does not show real decisions.")


def place():
    """The lines above the title. Filled by mount() once the page has run."""
    return st.container(key="state-bar")


LEGEND = [("grey", "gris", "inactif"), ("blue", "bleu", "normal"), ("amber", "orange", "à vérifier"), ("red", "rouge", "attaque")]


def legend():
    """The scene legend: a colour is never alone -- its state is always written next to it."""
    chips = "".join(f'<span><i style="color:{COLOURS[c]};font-style:normal">■</i> <b>{n}</b> {w}</span>' for c, n, w in LEGEND)
    st.markdown(f'<div class="dx-legend">{chips}'
                f'<span>PC → pare-feu (laisse passer le DNS) → {ui.esc(names.GARDIEN)} ({ui.esc(names.RAPIDE)}, {ui.esc(names.DEGUISEMENT)}, {ui.esc(names.PATIENT)}) → Internet</span></div>',
                unsafe_allow_html=True)


def mount(slot):
    """Called after the page, so that a new choice of traffic is seen in the same run. A live log is read again every 20 seconds."""
    if not st.session_state.get("expert"):                 # the simple pages draw the in-flow scene themselves: never two scenes
        return

    @st.fragment(run_every="20s" if st.session_state.get("source") == monitor.LIVE else None)
    def scene():
        m = message(st.session_state.get("demo_state"), *current())
        ui.state_badge(m["state"], m["title"], m["note"])
        legend()
        _scene(data={"state": m["state"], "verdict": m["verdict"], "demo": m["demo"], "attacker": m["attacker"],
                     "colours": COLOURS, "detectors": m["detectors"]}, key="network-background", height=1)
    with slot:
        scene()
