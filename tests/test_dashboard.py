"""Every dashboard page runs without an exception (streamlit.testing.v1.AppTest) and shows its caveat.

Pages whose data are missing (for example in a fresh clone without the datasets) must
show a message, not fail.
"""
import html
import re
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import ui

APP = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"
SIMPLE = ["Accueil", "Simulation", "Aide"]
PAGES = ["Live Monitor", "Alerts & Hosts", "Simulation (tous les scénarios)", "Explainability", "Reliability", "Results", "Overview", "About"]
JARGON = ("FPR", "seuil", "threshold", "score", "entropie", "entropy", "SHAP", "qtype", "v3", "v6", "v14", "baseline", "DNS", "TPR", "AUC")


def open_page(page):
    """An expert page: the "Mode expert" switch is turned on first."""
    at = AppTest.from_file(str(APP), default_timeout=120)
    at.run()
    assert at.sidebar.radio[0].options == SIMPLE
    at.sidebar.toggle[0].set_value(True).run()
    assert at.sidebar.radio[0].options == SIMPLE + PAGES
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, f"{page}: {at.exception}"
    return at


def text(at):
    return " ".join(str(e.value) for k in ("warning", "error", "info", "success", "markdown", "caption", "text") for e in at.get(k))


@pytest.mark.parametrize("page,words", [
    ("Overview", ["GraphTunnel blind", "blocks nothing", "miss known tricks", "Honest limits"]),
    ("Live Monitor", ["never blocks", "not a probability", "Do not start this while the 48-hour capture runs"]),
    ("Alerts & Hosts", ["DRY-RUN", "Nothing is blocked", "REVIEW never alerts", "NOT EXECUTED", "5 of 6 tunnels"]),
    ("Explainability", ["not evidence of a cause", "needs no SHAP"]),
    ("Reliability", ["no probability is claimed", "exchangeable", "SYNTHETIC"]),
    ("Results", ["missed its blind target by a little", "Not a blind test", "there is no claim that it passed all", "future work", "16 fixed names", "SYNTHETIC"]),
    ("About", ["not a product", "sends no usage statistics"])])
def test_page_runs_and_shows_its_caveat(page, words):
    shown = text(open_page(page))
    assert not [w for w in words if w not in shown]


@pytest.mark.parametrize("study,words", [("Robust name models", "Not a blind test"), ("Sessions", "Peer baseline not testable"), ("Detector v4 (not adopted)", "v4 is not adopted"),
                                         ("SYNTHETIC encodings", "SYNTHETIC"), ("Detector v5", "not blind"), ("Another dataset (UFU)", "cross_dataset_seeds"), ("Cost", "benchmark")])
def test_earlier_studies(study, words):
    at = open_page("Results")
    next(s for s in at.selectbox if s.label == "Study").set_value(study).run()
    assert not at.exception and words in text(at)


@pytest.mark.parametrize("page", ["Live Monitor", "Alerts & Hosts"])
@pytest.mark.parametrize("traffic", ["Live log", "Upload a file"])
def test_other_sources_open_without_data(page, traffic, monkeypatch, tmp_path):
    from src.live import log
    monkeypatch.setattr(log.labels, "__defaults__", (tmp_path,))
    at = open_page(page)
    next(r for r in at.radio if r.label == "Traffic").set_value(traffic).run()
    assert not at.exception


def test_names_from_traffic_are_escaped(monkeypatch):
    shown = []
    monkeypatch.setattr(ui.st, "markdown", lambda x, **k: shown.append(x))
    ui.kpis([("<script>alert(1)</script>", "<b>", "&")])
    ui.badges("<img src=x>")
    ui.hero("<i>", "<u>")
    assert not any(t in "".join(shown) for t in ("<script>", "<img", "<b>", "<i>", "<u>"))


@pytest.mark.parametrize("page", PAGES)
def test_every_page_says_how_to_read_it(page):
    at = open_page(page)
    assert [e.label for e in at.main.expander].count("How to read this") == 1


def test_a_hint_is_escaped_and_reachable_by_keyboard(monkeypatch):
    shown = []
    monkeypatch.setattr(ui.st, "markdown", lambda x, **k: shown.append(x))
    ui.kpis([("a", "b", "c", 'x" onclick="y'), ("a", "b", "c")])
    ui.steps([("<b>", "<u>")])
    assert shown[0].count('tabindex="0"') == 1 and 'onclick="' not in shown[0] and "<b>" not in shown[1] and "<u>" not in shown[1]


def test_the_legend_explains_every_state():
    shown = text(open_page("Overview"))
    assert not [w for w in ("ATTAQUE DÉTECTÉE", "À VÉRIFIER", "NORMAL", "AUCUNE DÉCISION", "A person decides") if w not in shown]


def simple(page):
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    assert at.sidebar.toggle[0].value is False                 # "Mode expert" is off by default
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, f"{page}: {at.exception}"
    return at


@pytest.mark.parametrize("page", SIMPLE)
def test_a_simple_page_has_no_jargon(page):
    at = simple(page)
    shown = " ".join(str(e.value) for k in ("warning", "error", "info", "success", "markdown", "caption", "text") for e in at.get(k)
                     if not str(e.value).lstrip().startswith("<style"))           # the style sheet is not read by anyone
    shown += " ".join(b.label for b in at.button) + " ".join(e.label for e in at.expander)
    assert not [w for w in JARGON if re.search(rf"\b{re.escape(w)}\b", shown, re.I)]
    assert "How to read this" not in [e.label for e in at.main.expander]


def test_home_says_the_state_in_one_sentence_and_one_card():
    shown = text(simple("Accueil"))
    assert "Attaque détectée sur client-029" in shown and not [w for w in ("Quoi", "Quel PC", "Que faire") if w not in shown]
    assert "Voir les détails" in [e.label for e in simple("Accueil").expander]


def test_the_demo_list_tells_the_truth():
    """Every flagged PC is listed with its stored verdict; an alert where no theft was added is called a false alarm."""
    from dashboard import monitor, simple as pages
    v = monitor.demo()
    rows, n, rest = pages.demo_hosts(v)
    t = v["timeline"]
    flagged = set(t["host"])
    assert flagged <= {h for h, _, _ in rows}                                   # none hidden
    for h, state, word in rows:
        if h in set(t.loc[t["decision"] == "MALICIOUS", "host"]):
            assert state == "ATTACK" and (("vol ajouté" in word) == (h in set(v["truth"]["host"])))
    shown = html.unescape(text(simple("Accueil")))
    assert f"Il donne aussi l'alerte sur {n['false']} postes où rien n'a été ajouté : ce sont de fausses alertes." in shown
    assert "Les autres postes signalés sont à vérifier" not in shown              # the old sentence contradicted the list


def test_simulation_has_four_large_buttons_and_says_what_happens():
    at = simple("Simulation")
    assert [b.label for b in at.button] == ["Trafic normal", "Vol rapide", "Vol caché dans des mots", "Vol lent"]
    at.button[1].click().run()
    assert not at.exception and "Attaque détectée" in text(at)


def test_help_names_the_three_guardians_and_the_colours():
    shown = text(simple("Aide"))
    assert not [w for w in ("Rapide", "Déguisement", "Patient", "bleu", "orange", "rouge", "gris", "une personne décide") if w not in shown]


def test_expert_mode_off_hides_the_expert_pages_again():
    at = open_page("Results")
    at.sidebar.toggle[0].set_value(False).run()
    assert not at.exception and at.sidebar.radio[0].options == SIMPLE and at.sidebar.radio[0].value == "Accueil"


def test_the_dashboard_stays_on_this_computer():
    config = (APP.parents[1] / ".streamlit" / "config.toml").read_text(encoding="utf-8")
    assert "gatherUsageStats = false" in config and 'address = "localhost"' in config
    code = "".join(p.read_text(encoding="utf-8") for p in [*APP.parent.glob("*.py"), *APP.parent.glob("assets/*")])
    assert "http://" not in code and "https://" not in code and "@import" not in code
