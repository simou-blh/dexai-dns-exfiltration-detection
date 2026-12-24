"""The simple dashboard: Accueil, Simulation, Aide. For a person who knows nothing about AI.

One large sentence, the scene, the machines with a coloured dot and a word, and at most ONE incident card
(Quoi, Quel PC, Que faire). No technical word here: the numbers, the models and the research tables are
behind the "Mode expert" switch, unchanged. Every state shown comes from the same real decisions as the
expert pages (monitor.latest, monitor.live, the frozen engine): nothing is decided or invented here.
"""
from datetime import datetime

import streamlit as st

from dashboard import background, central, monitor, names, simulate, ui
from src.live import log, server

WORD = {"ATTACK": "attaque", "REVIEW": "à vérifier", "SAFE": "normal", "LEARNING": "apprentissage", "NONE": "pas de données"}
DOT = {"ATTACK": background.COLOURS["red"], "REVIEW": background.COLOURS["amber"], "SAFE": background.COLOURS["blue"],
       "LEARNING": background.COLOURS["grey"], "NONE": background.COLOURS["grey"]}
MARK = {"ATTACK": "▲", "REVIEW": "◆", "SAFE": "●", "LEARNING": "◌", "NONE": "○"}      # never colour alone
QUOI = {"v3": "Vol de données rapide", "qtype": "Données cachées dans des mots ordinaires", "v6": "Vol lent, heure après heure"}
POURQUOI = {"v3": "Beaucoup de noms bizarres, envoyés en très peu de temps.",
            "qtype": "Des mots ordinaires, mais envoyés d'une façon inhabituelle.",
            "v6": "Le même site reçoit des noms nouveaux, heure après heure."}
SOURCES = {"Démonstration": monitor.DEMO, "Ce poste": monitor.LIVE, "Serveur DNS central": monitor.CENTRAL}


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
    pick = st.session_state.get("source", monitor.DEMO)
    if pick == monitor.LIVE:
        return _live()
    if pick == monitor.CENTRAL:
        return _central()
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


def _plural(n, words):
    """'3 lignes illisibles', '1 poste', '0 ligne illisible' (French: no plural under 2)."""
    return f"{n} " + (" ".join(w + "s" for w in words.split()) if n > 1 else words)


def _central():
    """A central DNS server: every PC it has seen, each judged on its own. The headline names the PC that is
    attacked, with its address, so that a person can find it; the list shows every PC that is not normal."""
    label = central.chosen()
    if label is None:
        return _empty("Pas encore de données", "Aucun serveur central n'est lu sur cet ordinateur. Choisissez « Démonstration » à gauche.")
    s, pcs = central.read(label)
    if not pcs:
        return _empty("Pas encore analysé", "Le journal du serveur est lu, mais aucun poste n'y a encore été vu.")
    state = central.overall(pcs)
    by = {k: [p for p in pcs if p["state"] == k] for k in central.RANK}
    learning = by["LEARNING"]
    left = max((int(p["status"].get("baseline_needed", 24)) - int(p["status"].get("baseline_hours", 0)) for p in learning if p["status"]), default=0)
    bad = by["ATTACK"]
    head = {"ATTACK": f"Attaque détectée sur le poste {central.name(bad[0])}" + (f" et {_plural(len(bad) - 1, 'autre poste')}" if len(bad) > 1 else "")
            if bad else "", "REVIEW": "À vérifier", "SAFE": "Tout va bien", "LEARNING": "Apprentissage en cours", "NONE": "Pas encore analysé"}[state]
    still = f" {_plural(len(learning), 'poste')} encore en apprentissage : {names.RAPIDE} les protège déjà." if learning else ""
    sub = {"ATTACK": "", "REVIEW": f"Un comportement inhabituel est suivi sur {_plural(len(by['REVIEW']), 'poste')}. Ce n'est pas encore une attaque.",
           "SAFE": "Aucune attaque dans la dernière heure, sur aucun poste." + still,
           "LEARNING": f"Encore environ {left} h pour apprendre ce qui est normal sur chaque poste. {names.RAPIDE} protège déjà.",
           "NONE": "Le détecteur n'a encore lu aucun poste."}[state]
    who_of = {p["label"]: central.name(p) for p in pcs}
    card, last, t0 = None, None, None
    if bad:
        status, v = central.live(label, bad[0])
        found = (v or {}).get("incidents") or []
        card, t0 = (found[0] if found else None), (status or {}).get("t0")
    else:                                                       # the newest past attack, on any PC
        best = None
        for p in pcs:
            if p["status"] and (p["status"].get("decisions") or {}).get("MALICIOUS"):
                status, v = central.live(label, p)
                for i in (v or {}).get("incidents") or []:
                    when = float(status.get("t0") or 0) + float(i["end_h"]) * 3600
                    if best is None or when > best[0]:
                        best = (when, i, status.get("t0"))
        if best:
            _, last, t0 = best
    shown = [p for p in pcs if p["state"] != "SAFE"] if len(pcs) > 12 else pcs   # a big network: the normal PCs are counted
    c = s["counts"]
    honest = (f"Serveur central « {label} » : {c['queries']:,} requêtes lues".replace(",", " ") + f", {_plural(len(pcs), 'poste')}, "
              f"{_plural(c['unreadable'], 'ligne illisible')}. Chaque poste est jugé seul ; des postes derrière un même routeur comptent pour un seul.")
    return {"state": state, "headline": head, "sub": sub, "hosts": [(central.name(p), p["state"]) for p in shown], "card": card, "last": last,
            "t0": t0, "who": lambda host: who_of.get(host, host), "honest": honest, "rest": len(pcs) - len(shown)}


FAUSSE, AJOUTE, DOUTE, MANQUE = "alerte · rien ajouté : fausse alerte", "alerte · vol ajouté", "à vérifier", "vol ajouté, non vu"


def demo_hosts(v, v14):
    """Every flagged PC of the demonstration with its v14 verdict (the display run, attribution_demo_v14.json), and
    whether a theft was added on it. A MALICIOUS PC where nothing was added is a false alarm: it is shown, and called
    so. A PC where a theft was added but v14 did not alert is shown too ("non vu"). The counts come from the file.
    Returns [(host, state, word)], the counts, and the number of other PCs of the recording, all normal."""
    rows = [(r["host"], "ATTACK" if r["v14"] == "MALICIOUS" else "REVIEW",
             (AJOUTE if r["theft_added"] else FAUSSE) if r["v14"] == "MALICIOUS" else DOUTE) for r in v14["hosts"]]
    rows.sort(key=lambda r: [AJOUTE, FAUSSE, DOUTE].index(r[2]))              # stable: the file's order inside each group
    mal = {h for h, s, _ in rows if s == "ATTACK"}
    rows += [(p["host"], "SAFE", MANQUE) for p in v14["placed_tunnels"] if p["v14"] != "MALICIOUS" and p["host"] not in mal]
    s = v14["summary"]
    counts = {"added": s["thefts_added"], "seen": s["thefts_found"], "false": s["false_alarm_hosts"]}
    rest = max(0, int(v.get("clients") or 0) - len({h for h, _, _ in rows}))
    return rows, counts, rest


def _demo():
    v = monitor.demo()
    if v is None:
        return _empty("Pas de démonstration", "Le fichier de démonstration manque sur cet ordinateur.")
    v14 = monitor.demo_v14()
    if v14 is None:
        return _empty("Pas de démonstration", "Le verdict du détecteur final manque sur cet ordinateur.")
    rows, n, rest = demo_hosts(v, v14)
    bad = {h for h, s, _ in rows if s == "ATTACK"}
    found = [i for i in v["incidents"] if i["host"] in bad]                    # the cards follow the v14 verdict
    attacked = [h for h, s, _ in rows if s == "ATTACK"]
    state = "ATTACK" if attacked else "REVIEW" if any(s == "REVIEW" for _, s, _ in rows) else "SAFE"
    head = {"ATTACK": f"Attaque détectée sur {found[0]['host'] if found else attacked[0] if attacked else ''}", "REVIEW": "À vérifier", "SAFE": "Tout va bien"}[state]
    honest = (f"{n['added']} vols ont été ajoutés exprès. DexGuardDz en voit {n['seen']}."
              + (f" Il donne aussi l'alerte sur {n['false']} postes où rien n'a été ajouté : ce sont de fausses alertes." if n["false"] else ""))
    return {"state": state, "headline": head, "hosts": [(h, s) for h, s, _ in rows], "words": [w for _, _, w in rows], "card": found[0] if found else None,
            "last": None, "t0": None, "sub": f"Démonstration : le trafic d'un campus, avec {n['added']} vols ajoutés exprès.", "honest": honest,
            "rest": rest, "who": lambda host: host}


# ---- drawing --------------------------------------------------------------------------------------------

def big(s):
    sub = f"<p>{ui.esc(s['sub'])}</p>" if s.get("sub") else ""
    st.markdown(f'<div class="dx-big" role="status" style="--dx-mark:{DOT[s["state"]]}"><h1>{MARK[s["state"]]} {ui.esc(s["headline"])}</h1>{sub}</div>',
                unsafe_allow_html=True)


def hosts(s):
    """Every flagged PC, none hidden, each with a coloured mark and a word."""
    if not s["hosts"]:
        return
    words = s.get("words") or [WORD[st8] for _, st8 in s["hosts"]]
    items = "".join(f'<span><i style="color:{DOT[st8]}">{MARK[st8]}</i><b>{ui.esc(h)}</b> · {ui.esc(w)}</span>' for (h, st8), w in zip(s["hosts"], words))
    if s.get("rest"):
        items += f'<span><i style="color:{DOT["SAFE"]}">●</i>{s["rest"]} autres postes · normal</span>'
    honest = f'<p class="dx-say">{ui.esc(s["honest"])}</p>' if s.get("honest") else ""
    st.markdown(f'<div class="dx-block">Postes</div>{honest}<div class="dx-hosts">{items}</div>', unsafe_allow_html=True)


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
    """In the sidebar, on Accueil: the recorded demonstration, the live log of this computer ("Ce poste"), or a
    central DNS server, where every PC is judged on its own."""
    now = next((k for k, v in SOURCES.items() if v == st.session_state.get("source")), "Démonstration")
    pick = st.radio("Regarder", list(SOURCES), index=list(SOURCES).index(now), key="simple_source")
    st.session_state["source"] = SOURCES[pick]
    labels = log.labels()
    if SOURCES[pick] == monitor.LIVE and len(labels) > 1:
        kept = st.session_state.get("label")
        st.session_state["label"] = st.selectbox("Poste", labels, index=labels.index(kept) if kept in labels else 0, key="simple_label")
    servers = server.labels()
    if SOURCES[pick] == monitor.CENTRAL and len(servers) > 1:
        st.session_state["server_label"] = st.selectbox("Serveur", servers, index=servers.index(central.chosen()), key="simple_server")


# ---- the three pages ------------------------------------------------------------------------------------

def page_home():
    def body():
        # first screen: the headline in a clear band (dx-top), then the scene of the page (background.mount) below it;
        # the PCs and the card come on scroll, on a solid panel (dx-below)
        s = situation()
        with st.container(key="dx-first"):
            with st.container(key="dx-top"):
                big(s)
        with st.container(key="dx-below"):
            hosts(s)
            if s["card"] is not None:
                card(s["card"], s, "now")
            elif s["last"] is not None:
                st.markdown('<div class="dx-block">Dernière attaque</div>', unsafe_allow_html=True)
                with st.expander(f"{_when(s['last'], s['t0'])[0].upper()}{_when(s['last'], s['t0'])[1:]}, {s['who'](s['last']['host'])} — voir les détails",
                                 key="last-attack"):
                    card(s["last"], s, "last", open_details=True)
    if st.session_state.get("source") in monitor.REFRESH:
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
    with st.container(key="dx-top"):                   # the clear band; the scene of the page follows the scenario below it
        _simulation()


def _simulation():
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
        return
    state, said = outcome(v)
    big({"state": state, "headline": said, "sub": SIMPLE[pick][1]})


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
    st.markdown('<p class="dx-say">DexGuardDz prévient. Il ne bloque rien : une personne décide.</p>', unsafe_allow_html=True)
