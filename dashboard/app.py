"""DexGuardDz dashboard: a window on the frozen detectors and the results of the experiments.

Run from the project root:  python -m streamlit run dashboard/app.py
The normal menu has three simple pages (Accueil, Simulation, Aide) for a person who knows nothing about AI.
Everything technical -- the live monitor in detail, alerts, explanations, reliability, results -- is behind
the "Mode expert" switch, off by default, unchanged. REVIEW means "unsure"; it is not an attack label and
never alerts. Nothing is blocked.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st

from dashboard import background, home, monitor, simple, simulate, study, ui
from src.live import log

# `streamlit run dashboard/app.py -- --live-root <folder>`: read the live logs from a throw-away folder
# (a rehearsal, src.live.rehearse) instead of data/live
REHEARSAL = sys.argv[sys.argv.index("--live-root") + 1] if "--live-root" in sys.argv[:-1] else None
if REHEARSAL:
    log.use_root(REHEARSAL)

PAGES = {"Accueil": simple.page_home, "Simulation": simple.page_simulation, "Aide": simple.page_help}
EXPERT = {"Live Monitor": monitor.page_live, "Alerts & Hosts": monitor.page_alerts, monitor.SIM_PAGES[1]: simulate.page_simulation,
          "Explainability": study.page_explainability, "Reliability": study.page_reliability, "Results": study.page_results,
          "Overview": home.page_overview, "About": home.page_about}


def main():
    st.set_page_config(page_title="DexGuardDz", layout="wide")
    ui.style()
    expert = st.session_state.get("expert", False)
    pages = {**PAGES, **(EXPERT if expert else {})}
    if st.session_state.get("page") not in pages:          # the switch was turned off on an expert page
        st.session_state["page"] = "Accueil"
    with st.sidebar:
        st.markdown("## DexGuardDz")
        st.caption("Repère les vols de données cachés dans le trafic Internet.")
        choice = st.radio("Page", list(pages), label_visibility="collapsed", key="page")
        if choice == "Accueil":
            simple.source_picker()
        st.divider()
        st.toggle("Mode expert", key="expert", help="Les pages techniques : chiffres, versions des modèles, explications, résultats.")
        if expert:
            background.switch()
            st.caption("Dry-run only. Nothing is blocked. Models v3, v5 and v6 are frozen.")
        else:
            st.caption("DexGuardDz prévient. Il ne bloque rien.")
        if REHEARSAL:
            st.warning("Trafic de répétition, inventé : ce n'est pas le vrai journal.")
    slot = background.place()
    pages[choice]()
    background.mount(slot)


main()
