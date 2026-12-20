"""The animated DNS scene behind every page, its state badge, and the DEMO switch for presentations.

The scene follows the decisions of the traffic chosen on Live Monitor or Alerts & Hosts:
any MALICIOUS gives UNDER ATTACK, otherwise any REVIEW gives REVIEW NEEDED, otherwise SAFE.
Without a single decision the badge says so: no data is not the same as safe.
"""
import logging
from pathlib import Path

import streamlit as st

from dashboard import monitor, ui

TITLES = {"ATTACK": "▲ UNDER ATTACK", "REVIEW": "◆ REVIEW NEEDED", "SAFE": "● SAFE", "NONE": "○ NO DECISIONS YET"}
DEMO = {"Safe": "SAFE", "Attack": "ATTACK", "Review": "REVIEW"}
WALLS = ("v3", "v6", "v11")   # one firewall per detector; v11 is the lab testbed, not yet run
COLOURS = {"blue": ui.CYAN, "aqua": "#7fd3e3", "red": ui.STATUS["MALICIOUS"], "amber": ui.STATUS["REVIEW"], "orange": ui.ORANGE, "grey": "#737d8c", "ink": ui.INK, "muted": ui.MUTED, "surface": ui.SURFACE}   # blue: queries, aqua: answers, orange: the brick wall, grey: a wall whose detector has not run

_scene = st.components.v2.component("dexai_network_background", html="<span hidden></span>",
                                    js=(Path(__file__).parent / "assets" / "network_bg.js").read_text(encoding="utf-8"))


def state_of(counts):
    """counts: {decision: number} of the traffic shown, or None."""
    counts = counts or {}
    if counts.get("MALICIOUS", 0):
        return "ATTACK"
    if counts.get("REVIEW", 0):
        return "REVIEW"
    return "SAFE" if sum(counts.values()) else "NONE"


def current():
    """(counts, name, {detector: raised MALICIOUS}) of the traffic shown. The scene is decoration: if the lookup fails, it shows NO DECISIONS YET and the reason goes to the console only."""
    try:
        counts, where, mal = monitor.latest()
        state_of(counts)
        return counts, where, mal
    except Exception:
        logging.getLogger(__name__).warning("The background state could not be read. If the code has changed, restart the dashboard.", exc_info=True)
        return None, "state not available", None


def walls_of(demo, mal):
    """One entry per firewall: its detector and whether that detector decided MALICIOUS in the current data. v11 is the lab testbed, so it stays pending."""
    if demo in DEMO:
        red = DEMO[demo] == "ATTACK"
        fired = {"v3": red, "v6": red}
    else:
        fired = mal or {}
    return [{"label": d, "pending": True} if d == "v11" else {"label": d, "red": bool(fired.get(d))} for d in WALLS]


def message(demo, counts, where, mal=None):
    """What the scene and its badge show. A DEMO view always says that it is one."""
    walls = walls_of(demo, mal)
    if demo in DEMO:
        return {"state": DEMO[demo], "title": f"DEMO: {TITLES[DEMO[demo]]}", "note": "presentation view, not real decisions", "walls": walls}
    s = state_of(counts)
    return {"state": s, "title": TITLES[s], "note": {"ATTACK": "alert raised, nothing blocked", "REVIEW": "unsure, not an alert", "SAFE": "no alert", "NONE": "nothing scored"}[s] + f" · {where}", "walls": walls}


def switch():
    """The sidebar control."""
    pick = st.segmented_control("DEMO background", ["Off", *DEMO], default="Off", required=True, key="demo_state", width="stretch",
                                help="For presentations. It changes only the background and its badge, never a decision or a number on a page.")
    if pick in DEMO:
        st.caption("DEMO is on: the background does not show real decisions.")


def place():
    """The line above the title. It is filled by mount() once the page has run."""
    return st.container(key="state-bar")


def mount(slot):
    """Called after the page, so that a new choice of traffic is seen in the same run. A live log is read again every 20 seconds."""
    @st.fragment(run_every="20s" if st.session_state.get("source") == monitor.LIVE else None)
    def scene():
        m = message(st.session_state.get("demo_state"), *current())
        ui.state_badge(m["state"], m["title"], m["note"])
        _scene(data={"state": m["state"], "colours": COLOURS, "walls": m["walls"]}, key="network-background", height=1)
    with slot:
        scene()
