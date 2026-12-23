"""The simple dashboard: Accueil, Simulation, Aide. For a person who knows nothing about AI.

One large sentence, the scene, the machines with a coloured dot and a word, and at most ONE incident card
(Quoi, Quel PC, Que faire). No technical word here: the numbers, the models and the research tables are
behind the "Mode expert" switch, unchanged. Every state shown comes from the same real decisions as the
expert pages (monitor.latest, monitor.live, the frozen engine): nothing is decided or invented here.
"""
from datetime import datetime

import streamlit as st

from dashboard import background, monitor, names, simulate, ui
from src.live import log

WORD = {"ATTACK": "attaque", "REVIEW": "à vérifier", "SAFE": "normal", "LEARNING": "apprentissage", "NONE": "pas de données"}
DOT = {"ATTACK": background.COLOURS["red"], "REVIEW": background.COLOURS["amber"], "SAFE": background.COLOURS["blue"],
       "LEARNING": background.COLOURS["grey"], "NONE": background.COLOURS["grey"]}
MARK = {"ATTACK": "▲", "REVIEW": "◆", "SAFE": "●", "LEARNING": "◌", "NONE": "○"}      # never colour alone
QUOI = {"v3": "Vol de données rapide", "qtype": "Données cachées dans des mots ordinaires", "v6": "Vol lent, heure après heure"}
POURQUOI = {"v3": "Beaucoup de noms bizarres, envoyés en très peu de temps.",
            "qtype": "Des mots ordinaires, mais envoyés d'une façon inhabituelle.",
            "v6": "Le même site reçoit des noms nouveaux, heure après heure."}
SOURCES = {"Démonstration": monitor.DEMO, "En direct": monitor.LIVE}


# ---- what is happening, in plain words ---------------------------------------------------------------

def _when(i, t0):
    """The start of an incident as a clock time (live) or as an hour of the recording (demonstration)."""
    if t0:
        d = datetime.fromtimestamp(t0 + float(i["start_h"]) * 3600)
        return f"le {d:%d/%m} à {d:%H:%M}"
    return f"à l'heure {float(i['start_h']):.0f} de l'enregistrement"


def _combien(i):
    ev = i.get("evidence") or {}
    if "v3" in ev:
        return f"environ {ev['v3']['windows'] * ev['v3']['median_queries']:,.0f} messages".replace(",", " ")
    if "v6" in ev:
        return f"environ {ev['v6']['info_bytes']:,.0f} caractères par jour".replace(",", " ")
    return "pas estimé"


def situation():
    """Everything the Accueil page says. `who(host)` names a machine; a live log covers the whole source,
    so it is "ce poste (label)", never one identified PC among several."""
    if st.session_state.get("source", monitor.DEMO) == monitor.LIVE:
        return _live()
    return _demo()


def _empty(headline, sub):
    return {"state": "NONE", "headline": headline, "sub": sub, "hosts": [], "card": None, "last": None, "t0": None, "who": str}


def _live():
    labels = log.labels()
    if not labels:
        return _empty("Pas encore de données", "Aucun journal en direct sur cet ordinateur. Choisissez « Démonstration » à gauche.")
    label = st.session_state.get("label") if st.session_state.get("label") in labels else labels[0]
    status, v = monitor.live(label)
    if status is None:
        return _empty("Pas encore analysé", "Le journal existe, mais le détecteur ne l'a pas encore lu.")
    counts, _, _ = monitor.live_scene(status, label)
    state = background.state_of(counts)
    found = (v or {}).get("incidents") or []                        # newest first
    who = lambda host: f"ce poste ({label})"                         # noqa: E731 - the whole source, not one PC
    left = max(0, int(status.get("baseline_needed", 24)) - int(status.get("baseline_hours", 0)))
    head = {"ATTACK": f"Attaque détectée sur ce poste ({label})", "REVIEW": "À vérifier", "SAFE": "Tout va bien",
            "LEARNING": "Apprentissage en cours", "NONE": "Pas encore de données"}[state]
    sub = {"ATTACK": "", "REVIEW": "Un comportement inhabituel est suivi. Ce n'est pas encore une attaque.",
           "SAFE": "Aucune attaque dans la dernière heure.",
           "LEARNING": f"Encore environ {left} h pour apprendre ce qui est normal sur ce poste. {names.RAPIDE} protège déjà.",
           "NONE": "Le détecteur n'a encore rien lu."}[state]
    card = found[0] if state == "ATTACK" and found else None
    last = found[0] if state != "ATTACK" and found else None
    return {"state": state, "headline": head, "sub": sub, "hosts": [(f"Ce poste ({label})", state)], "card": card, "last": last,
            "t0": status.get("t0"), "who": who}


def _demo():
    v = monitor.demo()
    if v is None:
        return _empty("Pas de démonstration", "Le fichier de démonstration manque sur cet ordinateur.")
    found = v["incidents"]
    attacked = list(dict.fromkeys(i["host"] for i in found))
    t = v["timeline"]
    doubt = [h for h in dict.fromkeys(t.loc[t["decision"] == "REVIEW", "host"]) if h not in attacked] if len(t) else []
    state = "ATTACK" if attacked else "REVIEW" if doubt else "SAFE"
    head = {"ATTACK": f"Attaque détectée sur {attacked[0] if attacked else ''}", "REVIEW": "À vérifier", "SAFE": "Tout va bien"}[state]
    hosts = [(h, "ATTACK") for h in attacked] + [(h, "REVIEW") for h in doubt]
    return {"state": state, "headline": head, "hosts": hosts, "card": found[0] if found else None, "last": None, "t0": None,
            "sub": "Enregistrement de démonstration : le trafic d'un campus, avec six vols ajoutés exprès. Les autres postes signalés sont à vérifier.",
            "rest": max(0, int(v.get("clients", 0) or 0) - len(hosts)) if "clients" in v else None, "who": lambda host: host}


# ---- drawing --------------------------------------------------------------------------------------------

def big(s):
    sub = f"<p>{ui.esc(s['sub'])}</p>" if s.get("sub") else ""
    st.markdown(f'<div class="dx-big" role="status" style="--dx-mark:{DOT[s["state"]]}"><h1>{MARK[s["state"]]} {ui.esc(s["headline"])}</h1>{sub}</div>',
                unsafe_allow_html=True)


def hosts(s):
    if not s["hosts"]:
        return
    items = "".join(f'<span><i style="color:{DOT[st8]}">{MARK[st8]}</i><b>{ui.esc(h)}</b> · {WORD[st8]}</span>' for h, st8 in s["hosts"][:8])
    more = len(s["hosts"]) - 8
    if more > 0:
        items += f"<span>+ {more} autres postes signalés</span>"
    if s.get("rest"):
        items += f'<span><i style="color:{DOT["SAFE"]}">●</i>{s["rest"]} autres postes · normal</span>'
    st.markdown(f'<div class="dx-block">Postes</div><div class="dx-hosts">{items}</div>', unsafe_allow_html=True)


def card(i, s, key, open_details=False):
    """ONE incident: three lines, and the rest behind "Voir les détails" (shown at once when the card is
    already inside an expander: Streamlit does not nest them)."""
    al = list(i["alerts"])
    who = s["who"](i["host"])
    quoi = " + ".join(QUOI.get(d, "Activité suspecte") for d in al) or "Activité suspecte"
    faire = "Vérifier ce poste et prévenir le responsable informatique." if who.startswith("ce poste") else \
        f"Vérifier le poste {who} et prévenir le responsable informatique."
    rows = [("Quoi", quoi), ("Quel PC", who[0].upper() + who[1:] if who.startswith("ce poste") else who), ("Que faire", faire)]
    st.markdown('<div class="dx-simple">' + "".join(f"<div><span>{a}</span><span>{ui.esc(b)}</span></div>" for a, b in rows) + "</div>",
                unsafe_allow_html=True)
    with (st.container() if open_details else st.expander("Voir les détails", key=f"details-{key}")):
        more = [("Quand", _when(i, s["t0"])), ("Vers où", i["domain"]), ("Combien", _combien(i)),
                ("Pourquoi", " ".join(POURQUOI.get(d, "") for d in al).strip() or "—")]
        st.markdown('<div class="dx-simple">' + "".join(f"<div><span>{a}</span><span>{ui.esc(b)}</span></div>" for a, b in more) + "</div>",
                    unsafe_allow_html=True)


def source_picker():
    """In the sidebar, on Accueil: the recorded demonstration, or the live log of this computer."""
    now = next((k for k, v in SOURCES.items() if v == st.session_state.get("source")), "Démonstration")
    pick = st.radio("Regarder", list(SOURCES), index=list(SOURCES).index(now), key="simple_source")
    st.session_state["source"] = SOURCES[pick]
    labels = log.labels()
    if SOURCES[pick] == monitor.LIVE and len(labels) > 1:
        kept = st.session_state.get("label")
        st.session_state["label"] = st.selectbox("Poste", labels, index=labels.index(kept) if kept in labels else 0, key="simple_label")


# ---- the three pages ------------------------------------------------------------------------------------

def page_home():
    def body():
        s = situation()
        big(s)
        counts, _, dets = background.current()       # a failed lookup shows a grey scene, never an error
        background.panel_state(counts, dets)
        hosts(s)
        if s["card"] is not None:
            card(s["card"], s, "now")
        elif s["last"] is not None:
            st.markdown(f'<div class="dx-block">Dernière attaque</div>', unsafe_allow_html=True)
            with st.expander(f"{_when(s['last'], s['t0'])[0].upper()}{_when(s['last'], s['t0'])[1:]}, {s['who'](s['last']['host'])} — voir les détails",
                             key="last-attack"):
                card(s["last"], s, "last", open_details=True)
    if st.session_state.get("source") == monitor.LIVE:
        st.fragment(run_every="20s")(body)()                     # a live log is read again every 20 seconds
    else:
        body()


SIMPLE = {"normal": ("Trafic normal", "Des postes ordinaires visitent des sites connus."),
          "rapide": ("Vol rapide", "Un poste envoie en quelques minutes beaucoup de noms bizarres : des données volées, découpées en morceaux."),
          "deguisement": ("Vol caché dans des mots", "Un poste cache des données dans des mots ordinaires, envoyés d'une façon inhabituelle."),
          "patient": ("Vol lent", "Un poste envoie quelques noms nouveaux chaque heure, pendant des heures : un vol discret.")}


def outcome(v):
    """One sentence: what the real detector decided about the scenario."""
    info = v.get("v14")
    if info is not None:
        fired = [n for n in (names.RAPIDE, names.DEGUISEMENT, names.PATIENT) if info["fired"][n]]
        state = background.state_of(monitor.scene_counts(v))
    else:
        fired = [names.shown(d) for d, c in v["decisions"].items() if c.get("MALICIOUS")]
        state = background.state_of({d: monitor.total(v, d) for d in ui.MARK})
    host = v["incidents"][0]["host"] if v["incidents"] else None
    if state == "ATTACK":
        who = f" sur {host}" if host else ""
        return state, f"Attaque détectée{who} par {' et '.join(fired)}."
    if state == "REVIEW":
        return state, "À vérifier : un détecteur hésite. Ce n'est pas une alerte."
    return state, "Tout va bien : aucun détecteur ne s'est allumé."


def page_simulation():
    st.markdown('<p class="dx-say">Choisissez un trafic. Il est inventé ici, sans réseau, et le vrai détecteur décide.</p>', unsafe_allow_html=True)
    cache = st.session_state.setdefault("sim", {})
    for col, (key, (label, _)) in zip(st.columns(len(SIMPLE)), SIMPLE.items()):
        with col:
            if st.button(label, key=f"simbtn-{key}", width="stretch"):
                with st.spinner("Le détecteur regarde le trafic…"):
                    cache[key] = simulate.run_scenario(key)
                st.session_state["sim_pick"] = key
    pick = st.session_state.get("sim_pick")
    v = cache.get(pick) if pick in SIMPLE else None
    if v is None:
        background.panel(None)
        return
    state, said = outcome(v)
    big({"state": state, "headline": said, "sub": SIMPLE[pick][1]})
    background.panel(v)


def page_help():
    cards = [("⚡", names.RAPIDE, "Repère un flot de noms bizarres, minute par minute : un vol rapide."),
             ("🎭", names.DEGUISEMENT, "Repère des données cachées dans des mots ordinaires."),
             ("🐢", names.PATIENT, "Repère un vol lent et discret, qui dure des heures.")]
    st.markdown('<div class="dx-block">Les trois gardiens</div><div class="dx-help">'
                + "".join(f'<div><span class="dx-icon" aria-hidden="true">{i}</span><b>{ui.esc(n)}</b>{ui.esc(t)}</div>' for i, n, t in cards) + "</div>",
                unsafe_allow_html=True)
    colours = [("SAFE", "bleu", "normal"), ("REVIEW", "orange", "à vérifier : ce n'est pas encore une alerte"),
               ("ATTACK", "rouge", "attaque détectée"), ("NONE", "gris", "en attente : le gardien apprend, ou ce trafic ne le permet pas")]
    st.markdown('<div class="dx-block">Les couleurs</div><div class="dx-hosts" style="flex-direction:column;gap:.6rem">'
                + "".join(f'<span><i style="color:{DOT[s]}">{MARK[s]}</i><b>{c}</b> · {ui.esc(w)}</span>' for s, c, w in colours) + "</div>",
                unsafe_allow_html=True)
    st.markdown('<p class="dx-say">DEXAI prévient. Il ne bloque rien : une personne décide.</p>', unsafe_allow_html=True)
