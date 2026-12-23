"""Simulation mode: a local replay, for a presentation or a quick test.

NOTHING here touches the network. No capture, no real exfiltration: every scenario is a table of
made-up events (reserved .test domains, fictional PC names) built in memory. Each event then goes
through the REAL frozen engine -- the same v3, v6 and v14 the rest of the dashboard uses -- and the
page shows whatever the engine decides. No decision and no "which detector lit up" is ever hard-coded:
if a scenario is missed, or a different detector fires, the page shows that truth. Results live only in
st.session_state["sim"]; they are never written to disk, never mixed with live alerts or the committed
scientific results.

The generators make traffic that *should* exercise one detector, but the engine has the last word.
"""
import numpy as np
import pandas as pd
import streamlit as st

from dashboard import background, monitor, names, ui, verdict
from src.live import engine
from src.v4.longwin import HOUR

VERDICT_FR = {"MALICIOUS": "attaque détectée", "REVIEW": "à vérifier", "BENIGN": "normal", None: "—"}

# fictional machines and reserved .test domains (RFC 6761): nothing here can resolve or leave the host
PCS = ["pc-compta-01", "pc-rh-02", "pc-dev-03", "pc-accueil-04", "pc-labo-05"]
INFECTED = "pc-infecté-07"
BENIGN_NAMES = ["www", "mail", "cdn", "api", "update", "ntp", "vpn", "intra"]
BENIGN_DOMS = ["portail.test", "intranet.test", "service.test"]
WORDS = ("river stone maple cloud paper green table light north winter garden silver bridge candle forest "
         "copper meadow harbor ember willow pebble lantern meadow cedar").split()
B32 = "abcdefghijklmnopqrstuvwxyz234567"


def _rng(seed):
    return np.random.default_rng(seed)


def _b32(rng, n):
    return "".join(rng.choice(list(B32), n))


def normal(rng=None, hours=30):
    """Ordinary traffic from several PCs: common names, A records. Should stay BENIGN."""
    rng = rng or _rng(1)
    rows = []
    for h in range(hours):
        for pc in PCS:
            for m in range(0, 60, 6):
                for n in rng.choice(BENIGN_NAMES, 3, replace=False):
                    rows.append((h * HOUR + m * 60 + int(rng.integers(0, 50)), pc, f"{n}.{rng.choice(BENIGN_DOMS)}", "A"))
    return pd.DataFrame(rows, columns=["ts", "src", "name", "qtype"]).astype({"ts": float})


def fast_tunnel(rng=None, hours=30):
    """A fast encoded tunnel on one PC: bursts of high-entropy labels over TXT/NULL. Meant for Rapide (v3)."""
    rng = rng or _rng(2)
    rows = normal(rng, hours).values.tolist()
    for h in range(hours):
        for m in range(0, 60, 2):                       # a burst every two minutes
            for k in range(12):
                lab = f"{_b32(rng, 30)}.{_b32(rng, 20)}.c2.test"
                rows.append((h * HOUR + m * 60 + k, INFECTED, lab, rng.choice(["TXT", "NULL"])))
    return pd.DataFrame(rows, columns=["ts", "src", "name", "qtype"]).astype({"ts": float})


def fast_short(rng=None, minutes=5):
    """The SAME fast tunnel, but lasting only a few MINUTES instead of 30 hours. This is what a genuinely
    "fast" scenario looks like: too short for Patient (v6), which needs a clean baseline then persistence
    across several HOURS. Over minutes only Rapide (v3, 60-second windows) can react. The engine decides;
    we report whatever really fires."""
    rng = rng or _rng(6)
    rows = []
    for m in range(minutes):                            # a little ordinary traffic on the other PCs, same few minutes
        for pc in PCS:
            for n in rng.choice(BENIGN_NAMES, 2, replace=False):
                rows.append((m * 60 + int(rng.integers(0, 50)), pc, f"{n}.{rng.choice(BENIGN_DOMS)}", "A"))
    for m in range(minutes):                            # a dense tunnel burst every minute, on the infected PC
        for k in range(20):
            lab = f"{_b32(rng, 30)}.{_b32(rng, 20)}.c2.test"
            rows.append((m * 60 + k, INFECTED, lab, rng.choice(["TXT", "NULL"])))
    return pd.DataFrame(rows, columns=["ts", "src", "name", "qtype"]).astype({"ts": float})


def slow_tunnel(rng=None, hours=30):
    """A slow tunnel: a few rare encoded names per hour, appearing after a quiet baseline, then persisting.
    The clock is accelerated (the whole run is replayed at once). Meant for Patient (v6)."""
    rng = rng or _rng(3)
    rows = normal(rng, hours).values.tolist()
    for h in range(hours):
        if h < hours // 2:                              # a clean baseline first
            continue
        for k in range(8):                              # a handful of never-seen names each hour, over many hours
            lab = f"{_b32(rng, 22)}.slow.test"
            rows.append((h * HOUR + 120 + k * 7, INFECTED, lab, "A"))
    return pd.DataFrame(rows, columns=["ts", "src", "name", "qtype"]).astype({"ts": float})


def words_txt(rng=None, hours=30):
    """Ordinary dictionary words carried over TXT: low entropy, so Rapide is blind. Meant for Déguisement."""
    rng = rng or _rng(4)
    rows = normal(rng, hours).values.tolist()
    for h in range(hours):
        for m in range(0, 60, 5):                       # several words in every 10-minute window
            for k in range(6):
                w1, w2 = rng.choice(WORDS, 2)
                rows.append((h * HOUR + m * 60 + k, INFECTED, f"{w1}-{w2}{int(rng.integers(0, 99))}.words.test", "TXT"))
    return pd.DataFrame(rows, columns=["ts", "src", "name", "qtype"]).astype({"ts": float})


def all_together(rng=None, hours=30):
    """Every scenario at once, each on its own machine."""
    rng = rng or _rng(5)
    parts = [normal(_rng(10), hours)]
    for gen, pc in ((fast_tunnel, "pc-infecté-07"), (slow_tunnel, "pc-infecté-08"), (words_txt, "pc-infecté-09")):
        d = gen(_rng(11), hours)
        d = d[d["src"] == INFECTED].assign(src=pc)       # keep only the tunnel part, on a distinct PC
        parts.append(d)
    return pd.concat(parts, ignore_index=True).sort_values("ts", kind="stable").reset_index(drop=True)


# scenario key -> (French label, generator, the detector we built it to exercise, the simulated duration). The engine has the last word.
# NOTE on duration: every "hours=30" scenario replays 30 simulated hours at once (an accelerated clock). That is why
# Patient (v6) -- which needs a clean baseline then persistence over several hours -- can fire even in "fast": the fast
# BURSTS trip Rapide, but the tunnel also runs for 30 simulated hours, long enough for Patient. "Tunnel rapide (quelques
# minutes)" is the honest short version: a few minutes is too short for Patient, so only Rapide should react.
SCENARIOS = {
    "normal": ("Trafic normal", normal, "aucun (BÉNIN attendu)", "30 h simulées"),
    "fast": ("Tunnel rapide encodé (30 h)", fast_tunnel, names.RAPIDE, "30 h simulées"),
    "fast_short": ("Tunnel rapide (quelques minutes)", fast_short, names.RAPIDE, "5 min simulées"),
    "slow": ("Tunnel lent (horloge accélérée)", slow_tunnel, names.PATIENT, "30 h simulées"),
    "words": ("Mots ordinaires sur TXT", words_txt, names.DEGUISEMENT, "30 h simulées"),
    "all": ("Tout en même temps", all_together, f"{names.RAPIDE} + {names.DEGUISEMENT} + {names.PATIENT}", "30 h simulées"),
}


def run_scenario(key):
    """Generate the scenario, score it with the REAL frozen engine, and build a view (with the v14 verdict).
    Returns the view dict; raises nothing it does not mean to. Results are not written anywhere."""
    label, gen, _, _dur = SCENARIOS[key]
    ev = gen()
    det = monitor.frozen()
    rows, shap, info = engine.score(ev, det)
    v = monitor.view(f"SIMULATION · {label}", "Rejeu local d'événements fabriqués. Aucun trafic réseau. Le moteur gelé décide.", rows, shap, info, det["rule"])
    fv14 = monitor.v14_model()
    if fv14 is not None:
        try:
            v["v14"] = verdict.score(ev, det, fv14)[1]
        except Exception:
            # too short for the Patient layer (no baseline): keep the frozen per-detector engine output
            # (v3 runs, v6 reports "no baseline yet"), exactly as a short live log would show.
            pass
    return v


def _results_table(cache):
    """One row per scenario already run this session: what it was built for, what the engine decided, which detectors lit up."""
    out = []
    for key, (label, _gen, target, dur) in SCENARIOS.items():
        v = cache.get(key)
        if not v:
            continue
        info = v.get("v14")
        if info is not None:
            fired = ", ".join(n for n, f in info["fired"].items() if f) or "—"
            decision = VERDICT_FR[info["decision"]]
        else:                                           # v14 weights absent: fall back to the per-detector union
            fired = ", ".join(sorted({names.shown(d) for d, c in v["decisions"].items() if c.get("MALICIOUS")})) or "—"
            decision = VERDICT_FR["MALICIOUS" if monitor.total(v, "MALICIOUS") else "REVIEW" if monitor.total(v, "REVIEW") else "BENIGN"]
        out.append({"scénario": label, "durée simulée": dur, "construit pour": target, "décision du moteur": decision, "détecteurs allumés": fired})
    return pd.DataFrame(out)


def page_simulation():
    ui.hero("Simulation", "Un rejeu local pour une démonstration. Rien ne touche le réseau ; chaque événement passe par le moteur gelé, et la page montre ce qu'il décide.")
    st.error("**SIMULATION** — rejeu local uniquement. Aucun trafic réseau, aucune exfiltration réelle. "
             "Domaines `.test` réservés, noms de PC fictifs. Les décisions viennent du vrai moteur gelé ; rien n'est écrit sur le disque.")
    ui.guide("Choisissez un scénario. Chaque bouton fabrique un trafic d'exemple et le fait juger par le vrai moteur (v3, v6, v14).",
             f"Le scénario est *construit pour* exercer un détecteur, mais **le moteur a le dernier mot** : si un autre détecteur s'allume ou si rien n'est détecté, la page le montre.",
             "Chaque scénario a une **durée simulée** (voir le tableau). Les scénarios « 30 h » rejouent 30 heures d'un coup (horloge accélérée) : "
             "c'est pourquoi *Patient* peut s'allumer même dans « Tunnel rapide (30 h) » — les rafales déclenchent *Rapide*, mais le tunnel dure aussi 30 h, assez pour *Patient*.",
             "« Tunnel rapide (quelques minutes) » est la version honnête et courte : quelques minutes, c'est trop peu pour *Patient* (il lui faut plusieurs heures), donc seul *Rapide* devrait réagir.",
             "Les résultats restent dans cette session. Ils ne sont jamais mêlés aux alertes en direct ni aux résultats scientifiques.")
    cache = st.session_state.setdefault("sim", {})

    # the large, plainly visible scene for the audience: PCs -> pare-feu -> Gardien DEXAI (3 détecteurs) -> attaquant/Internet
    pick = st.session_state.get("sim_pick")
    with ui.glass("sim-scene"):
        st.caption(f"Le chemin du DNS : **PC → pare-feu** (laisse passer, ne bloque pas) **→ {names.GARDIEN}** "
                   f"({names.RAPIDE}, {names.DEGUISEMENT}, {names.PATIENT}) **→ Internet / attaquant**. "
                   "Seul un détecteur qui s'allume vraiment passe au rouge.")
        background.panel(cache.get(pick))

    cols = st.columns(len(SCENARIOS) + 1)
    for col, (key, (label, _g, _t, _d)) in zip(cols, SCENARIOS.items()):
        if col.button(label, key=f"sim_{key}", width="stretch"):
            with st.spinner("Le moteur gelé juge le trafic simulé"):
                cache[key] = run_scenario(key)
            st.session_state["sim_pick"] = key
            st.rerun()
    if cols[-1].button("Réinitialiser", key="sim_reset", width="stretch"):
        st.session_state["sim"] = {}
        st.session_state.pop("sim_pick", None)
        st.rerun()

    pick = st.session_state.get("sim_pick")
    if not pick or pick not in cache:
        st.info("Aucun scénario lancé. Cliquez sur un bouton ci-dessus.")
        return
    tbl = _results_table(cache)
    if len(tbl):
        with ui.glass("sim-table"):
            st.subheader("Ce que le moteur a vraiment décidé", help="Une ligne par scénario lancé. « Construit pour » est l'intention ; « décision du moteur » et « détecteurs allumés » sont la vérité, non réglée.")
            st.dataframe(tbl, hide_index=True, width="stretch")
            st.caption("Rien n'est réglé pour obtenir ces résultats : un scénario peut en allumer plus d'un, ou aucun.")
    monitor.monitor_body(cache[pick], "sim")
    found = cache[pick]["incidents"]
    if found:
        st.subheader("Incidents simulés")
        for n, i in enumerate(found[:10], 1):
            monitor.incident_card(i, n, found)
