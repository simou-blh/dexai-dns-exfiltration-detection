"""Pages Overview and About."""
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from dashboard.study import table


def page_overview():
    ui.hero("DexGuardDz", "Attackers can hide stolen data inside DNS; DexGuardDz watches the names computers look up, flags the hidden channels, explains each alert and says when it is unsure.")
    ui.guide("The final system is **v14** = **v3** (fast tunnels) + **v6** (slow tunnels) + a **query-type layer** (the mix of record types). All frozen; this is a dry-run and nothing is ever blocked.",
             "Background colour follows the latest decisions: ▲ **ATTAQUE DÉTECTÉE** (a MALICIOUS decision) > ◆ **À VÉRIFIER** (unsure) > ● **NORMAL** (no alert) > ○ **AUCUNE DÉCISION**.",
             "**Found** is the share of hidden channels (tunnels) that raised at least one alert. Higher is better.",
             "**False alarms** are harmless traffic that raised an alert. Lower is better.",
             "**Blind test** means the data was never used to build the detector: the strongest evidence here.")
    with st.expander("Le système final v14 — ses trois détecteurs (en français)"):
        st.markdown(
            "**v14** est le système final, adopté le 22/12/2026 après avoir satisfait ses quatre règles d'adoption. "
            "Une alerte d'une seule couche suffit.\n\n"
            "- **v3 — la forme des noms, par minute** : juge une fenêtre de 60 s (une source, un domaine, ≥ 5 requêtes) ; "
            "alerte seulement si la *forme des noms* **et** le *volume* sont d'accord.\n"
            "- **v6 — la persistance, par heure** : n'alerte une paire source-domaine que si **plusieurs heures anormales "
            "persistent** ; une seule heure étrange vaut au plus REVIEW, jamais une alerte.\n"
            "- **Couche type-de-requête — le mélange des types** (TXT, A, NULL…) : un modèle gelé, calibré **en laissant "
            "chaque outil hors de l'entraînement**. **Elle a besoin du type de requête ; sans lui, elle ne peut pas "
            "fonctionner** (c'est signalé dans le Live Monitor).\n\n"
            "Trois décisions : **MALVEILLANT**, **REVIEW** (jamais une alerte), **BÉNIN**. Le système recommande "
            "seulement ; il ne bloque rien.")
    b = table("final_blind_tests")
    if b is None:
        return
    bel = ui.dataset_label("Belgrade ISP")
    g = b[(b["dataset"] == "GraphTunnel") & b["detector"].str.startswith("v3")].iloc[0]
    v6fp = b[(b["dataset"] == "Belgrade ISP") & b["detector"].str.startswith("v6") & b["fpr"].notna()].iloc[0]
    ui.kpis([("v3 tunnels found", f"{g['found']:.0%}", "GraphTunnel blind, 24 lab tunnels", "Of 24 hidden channels made in a laboratory and never seen before, the share v3 alerted on. Higher is better."),
             ("v3 false alarms", f"{g['fpr']:.2%}", "GraphTunnel blind, limit 2%", "How often v3 alerted on harmless laboratory traffic. Lower is better. The limit was fixed before the test."),
             ("v6 false alarms", f"{v6fp['fpr']:.2%}", f"{bel}, real ISP traffic", "How often v6 alerted on a day of harmless traffic from a real network, never seen before. Lower is better."),
             ("Lab tunnel flagged", "100%", f"{bel}, counting REVIEW", "The one laboratory tunnel hidden in the real-ISP traffic was flagged every day, once unsure decisions are counted.")])
    ui.steps([("Watch", "Read the names that computers ask DNS for, and when."), ("Judge", "Two frozen detectors look for hidden data: v3 fast, v6 slow."),
              ("A person decides", "DexGuardDz explains and suggests. It blocks nothing.")])
    with ui.glass("tests"):
        st.subheader("False alarms in the blind tests", help="The final detectors only (v3, v6) on the two blind datasets. Each bar is the share of harmless traffic that raised an alert.")
        d = b[b["dataset"].isin(["GraphTunnel", "Belgrade ISP"]) & b["fpr"].notna() & b["detector"].str.startswith(("v3", "v6"))]
        x = [f"{r.detector.split(',')[0]} · {ui.dataset_label(r.dataset)}" for r in d.itertuples()]
        fig = go.Figure(go.Bar(x=d["fpr"], y=x, orientation="h", marker_color=ui.CYAN, text=[f"{v:.2%}" for v in d["fpr"]], textposition="outside", cliponaxis=False,
                               hovertemplate="%{y}: %{x:.2%}<extra></extra>"))
        fig.update_xaxes(range=[0, 1.25 * d["fpr"].max()])
        ui.chart(fig, "overview", height=240, x="", y="", percent="x")
        st.caption("Lower is better. GraphTunnel is laboratory traffic; the Belgrade ISP dataset is a day of real traffic. v3 counts 60-second windows, v6 counts domain-hours, so the two are not the same unit.")
    st.warning("These detectors miss known tricks, such as short bursts and small sets of repeated names, and every tunnel tested so far was from a laboratory. See Results, Honest limits.")


def page_about():
    ui.hero("About", "What this project is for, which data it uses, and the rules it follows.")
    ui.guide("**DNS** turns a name such as example.com into an address. Almost every program uses it, so hidden data can pass unnoticed.",
             "**Exfiltration** means data taken out of a network without permission.", "**Frozen** means that a detector is not changed any more, whatever a test shows.")
    a, b = st.columns(2)
    with a, ui.glass("about"):
        st.subheader("Purpose")
        st.markdown("DexGuardDz studies DNS exfiltration detection when the tool, the encoding or the network changes. The contribution is the method: "
                    "protocols and expectations written before each test, and failures reported like successes. This dashboard is only a window on it.\n\n"
                    "It is a research prototype, not a product. It does not replace a security team.")
        st.subheader("Privacy")
        st.markdown("- The Live Monitor keeps times, names and query types only. No answer, no address, no payload.\n- Addresses group queries and are never a feature.\n"
                    "- Uploaded files stay in memory.\n- Captures and logs are git-ignored and never shared.\n- The dashboard listens on this computer only and sends no usage statistics.")
    with b, ui.glass("data"):
        st.subheader("Data")
        st.markdown("- CIC-Bell-DNS-EXF-2021, Canadian Institute for Cybersecurity\n- UFU-Do53-EXF, Borges and Miani\n- Korving-F\n- Bubnov v2\n"
                    "- Tu et al. tunnel captures and campus traffic\n- GraphTunnel, Gao et al., IEEE TIFS 2024\n"
                    "- Belgrade ISP dataset: DNS Exfiltration Dataset, University of Belgrade, Mendeley Data V3, 2023, doi:10.17632/c4n7fckkz3.3, CC BY 4.0\n"
                    "\nFull citations and licences are in the docs folder. "
                    "Third-party captures are never redistributed, and no trained model is published.")
        st.subheader("Rules of the project")
        st.markdown("- Monitor only what you own or are allowed to monitor.\n- Nothing is executed or blocked.\n- SYNTHETIC data is always labelled.\n"
                    "- v3, v5, v6 and v14 (the final system) are frozen: no tuning after a result is seen.")
