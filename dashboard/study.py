"""Pages Explainability, Reliability and Results. They only show saved tables; nothing is fitted or scored here."""
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard import ui
from dashboard.monitor import demo
from src.data.inspect_quality import OUT_DIR, ROOT
from src.response.attribution import words

FIGURES = (ROOT / "results" / "figures", ROOT / "docs" / "figures")
NOT_BLIND = "Not a blind test. "
CAVEAT_HEX = (NOT_BLIND + "Choices were locked on CIC + SYNTHETIC hex/base32 names (robust_selection.json, commit 3a33827) before UFU was scored, "
              "but hex was chosen while we already knew that dnscat2 names are hex.")
CAVEAT_PEERS = "Peer baseline not testable: UFU never has 4 sources active in the same minute (0 sessions scored at 10 and 60 s, 33 at 300 s)."
CAVEAT_SYNTHETIC = "SYNTHETIC: generated names scored offline, not traffic from real tools."


def table(name):
    p = OUT_DIR / f"{name}.csv"
    if not p.exists():
        st.info(f"Missing {p.name}: run the corresponding experiment first.")
        return None
    return pd.read_csv(p)


def image(name, caption):
    for folder in FIGURES:                                       # results/figures is git-ignored, docs/figures is versioned
        if (folder / name).exists():
            st.image(str(folder / name), caption=caption)
            return


def percent(d, columns, digits=1):
    return d.assign(**{c: [f"{v:.{digits}%}" if pd.notna(v) else "none" for v in d[c]] for c in columns})


def shap_bar(values, key):
    v = pd.Series(values).sort_values()
    fig = go.Figure(go.Bar(x=v.values, y=[words(f) for f in v.index], orientation="h", marker_color=[ui.ORANGE if x > 0 else ui.CYAN for x in v],
                           text=[f"{x:+.2f}" for x in v], textposition="outside", cliponaxis=False, hovertemplate="%{y}: %{x:+.3f}<extra></extra>"))
    low, high = min(0, v.min()), max(0, v.max())
    fig.update_xaxes(range=[low - .45 * (high - low) * (low < 0), high + .45 * (high - low)])      # room for the numbers beside the bars
    ui.chart(fig, key, height=90 + 30 * len(v), x="SHAP value", y="")


# ---- Explainability

def page_explainability():
    ui.hero("Explainability", "Why did a detector raise an alert? These charts show which signs pushed it toward or away from an alert. They explain the behaviour of the model; this is not evidence of a cause.")
    ui.guide("**SHAP** splits one decision into parts, one for each sign that the model looks at.", "**Orange bars, right of 0**, push toward MALICIOUS. **Cyan bars, left of 0**, push away from it.",
             "A longer bar had more influence on this decision.", "v6 is a plain counting rule, so it can be read directly.")
    a, b, c = st.tabs(["v3: SHAP of an alert", "v6: a rule you can read", "First name models"])
    with a, ui.glass("shap"):
        v = demo()
        fast = [i for i in v["incidents"] if "v3" in i["evidence"]] if v else []
        if not fast:
            st.info("No demonstration file. Run `python -m src.experiments.attribution_demo`.")
        else:
            st.caption("From the recorded demonstration. v3 alerts only when both layers are high. Each is a Logistic Regression, so SHAP is exact; values are averaged over the seeds that alert. Right of 0 pushes toward MALICIOUS.")
            i = fast[st.selectbox("Incident", range(len(fast)), format_func=lambda k: f"{fast[k]['host']} and {fast[k]['domain']}")]
            left, right = st.columns(2)
            with left:
                st.markdown("**Name layer**")
                shap_bar(i["evidence"]["v3"]["name_shap"], "shap-name")
            with right:
                st.markdown("**Volume layer**")
                shap_bar(i["evidence"]["v3"]["volume_shap"], "shap-volume")
            st.text("\n".join(i["reasons"]))
    with b, ui.glass("rule"):
        st.markdown("**v6 has no learned model, so it needs no SHAP.** For each source and domain it counts the names that were asked at most 5 times in 24 hours.\n\n"
                    "1. The limit is 20 names, or the 99.5th percentile of the first hours of this network if that is higher.\n"
                    "2. It alerts when the count is over the limit in at least 4 of the last 6 hours.\n"
                    "3. Over the limit for a shorter time is REVIEW.\n"
                    "4. 134 domains that often use many new names in the development networks never alert. A tunnel hidden there is not seen.")
        st.caption("Never used as a feature: addresses, clock time, name length, query type, suffix.")
    with c:
        imp = table("explainability_importance")
        if imp is not None:
            with ui.glass("importance"):
                st.caption("The first models of the project judge single names. They are kept for comparison.")
                f = [k for k in imp if k.startswith("ci_")]
                g = imp[(imp["group"] == "test_time") & (imp["condition"] == "clean")].set_index("model")[f]
                fig = go.Figure([go.Bar(name=m, x=[words(k) for k in f], y=g.loc[m], marker_color=col) for m, col in zip(g.index, (ui.CYAN, ui.ORANGE, ui.VIOLET))])
                ui.chart(fig, "importance", y="share of mean |SHAP|", percent=True)
                st.dataframe(g.rename(columns=words).round(3))
        with ui.glass("local"):
            image("shap_local.png", "Local explanations of the first models")
            image("shap_stability.png", "Stability of the explanations under SYNTHETIC stress")


# ---- Reliability

def page_reliability():
    ui.hero("Reliability", "Can we trust the model when it says it is sure? And what happens when it is not?")
    ui.guide("**Calibration**: if a model says 90%, it should be right about 90 times in 100. The error (ECE or Brier) should be low.",
             "**REVIEW**: the model may hold back instead of guessing. Answering fewer cases usually means fewer errors.",
             "**Conformal**: a method with a coverage guarantee, which holds only while new traffic is like the calibration data.")
    st.info("These studies use the first name models. v3 and v6 give a rule margin, not a calibrated probability: no probability is claimed for them.")
    a, b, c = st.tabs(["Calibration", "REVIEW (selective)", "Conformal (policy C)"])
    with a, ui.glass("calibration"):
        cal = table("reliability_calibration")
        if cal is not None:
            st.warning("SYNTHETIC stress on features, not real traffic.")
            x, y = st.columns(2)
            kind = x.radio("Stress", ["noise", "mimicry"], horizontal=True)
            metric = y.selectbox("Metric (lower is better)", ["ece", "brier"], help="Both measure how far the stated confidence is from what really happens.")
            d = cal[(cal["scenario"] == "clean") | cal["scenario"].str.startswith(kind)].copy()
            d["level"] = [0.0 if s == "clean" else float(s.split("_")[1]) for s in d["scenario"]]
            model = x.selectbox("Model", sorted(d["model"].unique()))
            d = d[d["model"] == model].sort_values("level")
            fig = px.line(d, x="level", y=metric, color="calibration", markers=True, color_discrete_sequence=[ui.CYAN, ui.ORANGE, ui.VIOLET])
            ui.chart(fig, "calibration", x="strength of the stress", y=metric)
            image("reliability_diagrams.png", "Reliability diagrams (noise 1.0 and mimicry 0.2)")
    with b, ui.glass("selective"):
        curves, sel = table("reliability_risk_coverage"), table("reliability_selective")
        if curves is not None and sel is not None:
            st.caption("A model may answer REVIEW instead of guessing. Risk is the error among the answers it keeps. Policy A: threshold from clean data. Policy B: from data with SYNTHETIC stress.")
            x, y = st.columns(2)
            scenario = x.selectbox("Scenario", sorted(curves["scenario"].unique()))
            model = y.selectbox("Model ", sorted(curves["model"].unique()))
            d = curves[(curves["scenario"] == scenario) & (curves["model"] == model)].sort_values("coverage")
            fig = px.line(d, x="coverage", y="selective_risk", color="calibration", color_discrete_sequence=[ui.CYAN, ui.ORANGE, ui.VIOLET])
            ui.chart(fig, "risk", x="share of queries answered", y="error among them")
            k = ["policy", "calibration", "tau", "coverage", "selective_risk", "review_pct", "accepted_fn", "accepted_fp"]
            st.dataframe(sel[(sel["scenario"] == scenario) & (sel["model"] == model)][k].round(4), hide_index=True)
    with c, ui.glass("conformal"):
        st.warning("The coverage guarantee holds only when test traffic is exchangeable with the calibration data (clean CIC). Under shift (UFU) set coverage falls to 0.37-0.56. "
                   "Policy C is split conformal (see CONFIDERAI); it is not presented as a new method.")
        d = table("conformal_summary")
        if d is not None:
            x, y = st.columns(2)
            test, model = x.selectbox("Test", list(d["test"].unique())), y.selectbox("Model  ", list(d["model"].unique()))
            d = d[(d["test"] == test) & (d["model"] == model)]
            k = ["policy", "set_coverage_mean", "coverage_mean", "missed_attack_mean", "review_attack_mean", "review_benign_mean", "selective_risk_mean"]
            st.dataframe(d[[q for q in k if q in d]].round(4), hide_index=True)


# ---- Results

def blind_tests():
    st.warning("The final system v3+v6 met its target on some blind tests and missed it on others — there is no claim that it passed all of them. Detector v5 missed its blind target by a little "
               "(1.11%, limit 1%). Each row below shows the target met or missed; the lab benign is a script, not people.")
    o = table("blind_tests_overview")
    if o is not None:
        with ui.glass("overview"):
            st.subheader("Every blind test of the final system, met and missed", help="One row per target. 'met' or 'missed' is the verdict against the written target.")
            st.dataframe(o, hide_index=True)
            st.caption("Source: results/tables/blind_tests_overview.csv; each row cites the table it was copied from. The lab benign is a script with only 2 units — weak evidence, "
                       "as its protocol states. The real benign evidence is the Belgrade ISP, the iPhone and the owner's own capture.")
    b = table("final_blind_tests")
    if b is not None:
        with ui.glass("blind"):
            st.subheader("Detail per detector family on independent data", help="found: higher is better. fpr, the false positives: lower is better.")
            st.dataframe(percent(b, ["found", "fpr"], 2), hide_index=True)
            st.caption("found = share of names, or of tunnels with at least one alert (see unit); these two must not be compared. fpr = share of benign names, or of benign windows or hours. "
                       "Korving-F has no benign traffic.")
    if (OUT_DIR / "blind_own_summary.csv").exists():
        with ui.glass("own"):
            st.subheader("The owner's own traffic (real benign)")
            st.caption("v3 false alarms 0.00% (under 2%), v6 0.75% (under 1%): both met. v6 found 80.0% of the SYNTHETIC injected tunnels (target 80%, met); v3 found none (they are slower than it can see).")
            for n in ("blind_own_summary", "blind_own_summary_tunnels"):
                st.dataframe(table(n).round(4), hide_index=True)
    lab = table("lab_v11_detection")
    if lab is not None:
        with ui.glass("lab"):
            st.subheader("Closed lab (lab test 1): short 5-to-10-minute bursts")
            st.caption("On the short bursts it was built to probe, v3+v6 alerts on only 2 of the 7 measured runs — 5 of 7 were missed (3 reach at least REVIEW). The v11 query-type layer raises every measured run to MALICIOUS — "
                       "but two tools (dns2tcp, OzymanDNS) sent no traffic in 3 hours and could not be measured, and v11 is not adopted (see below). Lab benign is a script, weak evidence.")
            st.dataframe(lab, hide_index=True)
    ctu = table("ctu_v11_fp")
    if ctu is not None:
        with ui.glass("ctu"):
            st.subheader("CTU-SME-11: real benign traffic, no tunnels")
            st.caption("Both v3+v6 and v11 miss the under-1% false-alarm target on the corporate Windows 7 Active-Directory host (1.63% and 1.71%); both meet it on the iPhone. v11 is slightly worse, not better.")
            st.dataframe(percent(ctu, ["malicious_rate"], 2), hide_index=True)
            st.caption("Later conditional-adoption test (v13, two more devices): on a second Windows host (Windows7full-2) v3+v6 raises 16.08% of 423 benign units — all single-label/NetBIOS name-service noise, 0% on real DNS. v13 clears those to 0% but then fails the REVIEW rule (9 per source-day, limit 5); on the Nokia phone both are clean. v13 was not adopted (see below).")
    with ui.glass("extensions"):
        st.subheader("v11 (frozen and blind-tested, not adopted); v12 and v13 (development only)")
        st.markdown(
            "- **v11** (v3+v6 + a query-type layer) was **frozen and blind-tested twice** (held-out lab, and CTU real benign). It had two successes: lab detection — **7 of 7 measured runs** (v3+v6 reached 2) — "
            "and it met the false-alarm target on the CTU iPhone (0.11%, under 1%). It **missed its other targets**: lab benign false alarms (2 of 2 units, n=2, weak); the wildcard-probe target could not be tested "
            "(no wildcard units captured); two tools (dns2tcp, OzymanDNS) sent no traffic and could not be measured; and on the real corporate Windows host its false-alarm rate is 1.71%, over the 1% target. "
            "It adds false alarms without a validated detection gain, so it is **not adopted**.\n"
            "- **v12** failed its pre-registered development gates and was not frozen (development only — future work). **v13** was then given a conditional-adoption protocol — frozen, scored **once** beside v3+v6 on two further CTU-SME-11 benign devices (archives MD5-matched to Zenodo first), adopted only if it met every rule on every device. "
            "On Windows7full-2 v13 met the false-alarm rule (0% vs v3+v6's 16.08%) but **failed the REVIEW rule (9 per source-day, limit 5)**; on the Nokia phone both were clean; the two lab rules depend on a lab run that was not built. "
            "v13's 0% rests on its scope filter forcing 73% of that host's benign traffic out of scope (weak evidence), and its REVIEW failure comes from its retrained query-type layer, not the v6 downgrade. **v13 was not adopted.**\n"
            "- **v3+v6 remains the final system.**")


def both_detectors():
    st.warning(NOT_BLIND + "Development results: one tool and one network held out for v3, one network held out for v6. These held-out numbers are not blind; v6's blind results are on the Blind tests tab.")
    s = table("v6_summary")
    if s is not None:
        with ui.glass("v6"):
            st.subheader("v6: slow tunnels written to escape v5 (SYNTHETIC)")
            a, b = st.columns(2)
            for col, what, title, key in ((a, "tunnels", "Tunnels alerted (target: 80%)", "v6-recall"), (b, "fpr", "False positives (target: under 1%)", "v6-fpr")):
                with col:
                    st.markdown(f"**{title}**")
                    fig = go.Figure([go.Bar(name=m, x=s["net"], y=s[f"{what}_{m}"], marker_color=c, text=[f"{v:.2%}" if what == "fpr" else f"{v:.0%}" for v in s[f"{what}_{m}"]],
                                            textposition="outside", cliponaxis=False) for m, c in (("v6", ui.CYAN), ("v5", ui.ORANGE))])
                    fig.add_hline(y=.8 if what == "tunnels" else .01, line_dash="dot", line_color=ui.MUTED)
                    ui.chart(fig, key, percent=True if what == "tunnels" else "y")
            st.dataframe(percent(s, [c for c in s if c.startswith(("tunnels_", "fpr_", "recorded_"))], 2), hide_index=True)
            st.caption("Dotted lines: targets. False positives: share of benign domains and hours. GraphTunnel without its guessed subdomains. recorded = the short laboratory tunnels, which v6 is not made for.")
    v = table("final_v3_tools")
    if v is not None:
        with ui.glass("v3"):
            st.subheader("v3: fast tunnels, one tool and one network held out together")
            st.dataframe(percent(percent(v, [k for k in v if k.startswith("alerted") or k == "worst_tunnels_alerted"]), ["worst_fpr"], 2), hide_index=True)
            st.caption("Target: 80% of tunnels alerted whichever network is missing, and under 2% of benign 60-second windows. Three tools have one or two tunnels.")


def capacity():
    c = table("v6_capacity")
    if c is None:
        return
    steady = c[c["strategy"] != "burst"].groupby(["method", "site"])[["bytes_words", "bytes_long_names"]].max().reset_index()
    burst = c[c["strategy"] == "burst"].iloc[0]
    six, five = (steady[steady["method"] == m].set_index("site")["bytes_long_names"] / 1000 for m in ("v6", "v5"))
    ui.kpis([("Steady tunnel under v6", f"{six.min():.0f} to {six.max():.0f} KB", "a day, one domain, longest possible names", "The most data that a constant hidden channel could move in a day without an alert from v6. Lower is better."),
             ("The same under v5", f"{five.min():.0f} to {five.max():.0f} KB", "a day", "The same measure for the older detector v5."),
             ("Burst that v6 misses", f"{burst['bytes_long_names'] / 1000:.0f} KB", "a day: 3 active hours in every 6", "v6 needs several high hours. A channel that works in short bursts stays under that."),
             ("Burst, names made of words", f"{burst['bytes_words'] / 1000:.1f} KB", "a day", "The same burst when the names are made of ordinary words, which carry less data.")])
    with ui.glass("capacity"):
        st.subheader("Most bytes a day without an alert, steady tunnel")
        fig = go.Figure([go.Bar(name=m, x=x.index, y=x.values, marker_color=k, text=[f"{v:.0f} KB" for v in x], textposition="outside", cliponaxis=False)
                         for m, x, k in (("v6", six, ui.CYAN), ("v5", five, ui.ORANGE))])
        ui.chart(fig, "capacity", y="KB a day, one domain")
        t = c.loc[c.groupby(["method", "site", "strategy"])["bytes_long_names"].idxmax()]
        kinds = {"new": "new names, each repeated", "set": "fixed set of names, the order carries the data", "burst": "burst in few hours"}
        st.dataframe(t.assign(strategy=t["strategy"].map(kinds)).rename(columns={"site": "limits learned on", "size": "repeats, set size or hours", "per_day": "names or queries a day",
                     "bytes_words": "bytes a day, word names", "bytes_long_names": "bytes a day, longest names"}).round(0), hide_index=True)
        st.caption("SYNTHETIC streams, searched up to 4 queries a minute, where v3 starts to look. Several domains multiply these figures, and a whitelisted domain has no limit. "
                   "They are limits of this rule against streams we wrote, not a guarantee.")


def limits():
    with ui.glass("limits"):
        st.subheader("What these results do not show")
        st.markdown(
            "- **False alarms on a corporate Windows network.** On the CTU-SME-11 Windows 7 host v3+v6 flags 1.63% of benign units (target under 1%) — v6's burst rule fires on high-volume Google-service "
            "and NetBIOS look-ups. Windows / Active-Directory telemetry is a known false-alarm source.\n"
            "- **High REVIEW volume on GraphTunnel.** v6 puts about 235 units into REVIEW there, and held-out benign reaches 236 REVIEW per source per day — far above the 5-per-source-day a reviewer can absorb. "
            "REVIEW never alerts, but the queue is not free.\n"
            "- **Short 5-to-10-minute bursts are mostly missed:** v3+v6 alerts on only 2 of the 7 measured lab runs — 5 of 7 missed. A set of 16 fixed names also escapes v6 at any speed, and bursts can carry about 396 KB a day.\n"
            "- **Query padding evades the rare-name count:** 500 benign pad names drop a 30-query unit's uniqueness from 1.0 to 0.058; a padded, word-based tunnel would evade both layers.\n"
            "- **v3 sees fast tunnels only:** at least 5 queries a minute to one domain. v6 needs clean first hours — a tunnel already running raises the limit.\n"
            "- **All tunnels come from laboratories or are SYNTHETIC;** only benign traffic (Belgrade ISP, iPhone, own capture, CTU Windows) is real.\n"
            "- **Encrypted DNS is invisible** (browsers with secure DNS, VPNs).\n"
            "- **False alarms are normal.** Content networks, security products and telemetry can look like tunnels. A person must decide.\n"
            "- **Several blind tests were missed:** v2 on Tu et al., v5 on GraphTunnel, the name models on Korving-F, v3 on the Belgrade ISP benign, v3+v6 on the CTU Windows host.\n"
            "- **No novelty is claimed** for counting names, persistence or calibration.")


def earlier():
    with ui.glass("earlier"):
        pick = st.selectbox("Study", ["Detector v5", "Detector v4 (not adopted)", "Robust name models", "Sessions", "Another dataset (UFU)", "SYNTHETIC encodings", "Cost"])
        if pick == "Detector v5":
            st.caption("Development test, not blind.")
            names = ["v5_summary_words", "blind_graphtunnel_summary_v5"]
        elif pick == "Detector v4 (not adopted)":
            st.warning("Target missed, v4 is not adopted. A plain count of distinct subdomains does better than v4, but it raises too many false alarms on the Tu campus network.")
            names = ["v4_summary_adversary"]
        elif pick == "Robust name models":
            st.warning(CAVEAT_HEX)
            image("robust_tradeoff.png", "Recall of the first and the robust models")
            names = ["robust_final_summary"]
        elif pick == "Sessions":
            st.warning(CAVEAT_PEERS)
            names = ["session_detection_summary"]
        elif pick == "Another dataset (UFU)":
            image("cross_dataset.png", "Detection and REVIEW on another tool")
            names = ["cross_dataset_seeds"]
        elif pick == "SYNTHETIC encodings":
            st.warning(CAVEAT_SYNTHETIC)
            names = ["encoding_robustness_summary"]
        else:
            names = ["benchmark_detection", "benchmark_calibration", "benchmark_pipeline"]
        for n in names:
            d = table(n)
            if d is not None:
                st.caption(n)
                st.dataframe(d.round(4), hide_index=True)


def page_results():
    ui.hero("Results", "How well the detectors did, how much an attacker could still hide, and what the numbers do not show.")
    ui.guide("**Blind tests** are the strongest evidence: the data was not used to build the detector.", "**found** should be high and **fpr** (false positives) should be low.",
             "**Attacker capacity** is how much data could still leave in a day without an alert. Lower is better.", "Read **Honest limits** before you quote a number.")
    for tab, show in zip(st.tabs(["Blind tests", "v3 + v6", "Attacker capacity", "Honest limits", "Earlier studies"]), (blind_tests, both_detectors, capacity, limits, earlier)):
        with tab:
            show()
