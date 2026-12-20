"""Pages Overview and About."""
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from dashboard.study import table


def page_overview():
    ui.hero("DEXAI", "Some attackers hide stolen data inside DNS, the system that turns website names into addresses. DEXAI looks for that, explains each alert, and says when it is unsure. Research prototype, defensive use only.")
    ui.badges("v3: fast tunnels", "v6: slow tunnels", "models frozen", "dry-run only")
    ui.legend()
    ui.steps([("Watch", "Read the names that computers ask DNS for, and when."), ("Judge", "Two frozen detectors look for hidden data: v3 fast, v6 slow."),
              ("A person decides", "DEXAI explains and suggests. It blocks nothing.")])
    ui.guide("**Found** is the share of hidden channels (tunnels) that raised at least one alert. Higher is better.",
             "**False positives** are harmless traffic that raised an alert. Lower is better.",
             "**Blind test** means the data was never used to build the detector. **Development** means it was, so the number is less strong evidence.",
             "**SYNTHETIC** means we generated the traffic ourselves. No real attack was ever scored.")
    b, s = table("final_blind_tests"), table("v6_summary")
    if b is None or s is None:
        return
    g = b[(b["dataset"] == "GraphTunnel") & b["detector"].str.startswith("v3")].iloc[0]
    ui.kpis([("v3 blind test: tunnels found", f"{g['found']:.1%}", "GraphTunnel, 24 laboratory tunnels", "Of 24 hidden channels made in a laboratory and never seen before, the share that v3 alerted on. Higher is better."),
             ("v3 blind test: false positives", f"{g['fpr']:.2%}", "of benign 60-second windows, limit 2%", "How often v3 raised an alert on harmless traffic. Lower is better. The limit was fixed before the test."),
             ("v6 development: slow tunnels found", f"{s['tunnels_v6'].min():.0%} to {s['tunnels_v6'].max():.0%}", "four networks, SYNTHETIC tunnels, target 80%", "Lowest and highest result over four networks. The target is missed where the number is under 80%. Not a blind test."),
             ("v6 development: false positives", f"{s['fpr_v6'].min():.2%} to {s['fpr_v6'].max():.2%}", "of domains and hours, limit 1%", "Lowest and highest share of harmless domains and hours with an alert. Lower is better. Not a blind test."),
             ("Blind test on own traffic", "open", "protocol locked, not scored", "The last test uses ordinary traffic of the project owner. The rules are fixed in advance and there is no result yet.")])
    left, right = st.columns([3, 2])
    with left, ui.glass("tests"):
        st.subheader("False alarms in the blind tests", help="Only the tests that used whole tunnels. Each bar is the share of harmless traffic that raised an alert.")
        d = b[(b["unit"] == "tunnels") & b["fpr"].notna() & ~b["detector"].str.startswith(("count", "v2, volume"))]
        x = [f"{r.detector.split(',')[0]} on {ui.dataset_label(r.dataset)}" for r in d.itertuples()]
        fig = go.Figure(go.Bar(x=d["fpr"], y=x, orientation="h", marker_color=ui.CYAN, text=[f"{v:.2%}" for v in d["fpr"]], textposition="outside", cliponaxis=False,
                               hovertemplate="%{y}: %{x:.2%}<extra></extra>"))
        fig.update_xaxes(range=[0, 1.18 * d["fpr"].max()])
        ui.chart(fig, "overview", height=230, x="", y="", percent="x")
        st.caption("Lower is better. Limits: v2 1%, v3 2%, v5 1%. v2 and v3 count windows, v5 counts domains and hours, so v5 cannot be compared directly.")
    with right, ui.glass("how"):
        st.subheader("How each detector decides", help="Both detectors are frozen: they are not changed after a result is seen.")
        st.markdown("1. Group the queries by source and domain. The source is never a model feature.\n"
                    "2. **v3** looks at one minute: do the names look coded, **and** is the volume unusual?\n"
                    "3. **v6** looks at 24 hours: too many rarely repeated names, for several hours?\n"
                    "4. **MALICIOUS** opens an incident. **REVIEW** means unsure and never alerts. **BENIGN** is everything else.\n"
                    "5. A person decides. DEXAI blocks nothing.")
    st.warning("These detectors miss known tricks, such as short bursts and small sets of repeated names. See Results, Honest limits.")


def page_about():
    ui.hero("About", "What this project is for, which data it uses, and the rules it follows.")
    ui.guide("**DNS** turns a name such as example.com into an address. Almost every program uses it, so hidden data can pass unnoticed.",
             "**Exfiltration** means data taken out of a network without permission.", "**Frozen** means that a detector is not changed any more, whatever a test shows.")
    a, b = st.columns(2)
    with a, ui.glass("about"):
        st.subheader("Purpose")
        st.markdown("DEXAI studies DNS exfiltration detection when the tool, the encoding or the network changes. The contribution is the method: "
                    "protocols and expectations written before each test, and failures reported like successes. This dashboard is only a window on it.\n\n"
                    "It is a research prototype, not a product. It does not replace a security team.")
        st.subheader("Privacy")
        st.markdown("- The Live Monitor keeps times and names only. No answer, no payload.\n- Addresses group queries and are never a feature.\n"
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
                    "- v3, v5 and v6 are frozen: no tuning after a result is seen.")
