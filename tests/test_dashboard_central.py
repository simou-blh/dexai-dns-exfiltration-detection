"""The "Serveur DNS central" source on Accueil: which PC is attacked, the learning state, every PC that is not
normal, the reader's counts; "Ce poste" keeps working; the expert pages and the scene follow the same files.
Synthetic .test traffic and documentation addresses (RFC 5737) in a throw-away folder; data/live is never used."""
import html
import re
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import central, monitor, names
from src.live import dnslog, engine, log, server, watch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_server_mode as srv                                   # noqa: E402 - the same synthetic traffic

APP = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"
JARGON = ("FPR", "seuil", "threshold", "score", "entropie", "entropy", "SHAP", "qtype", "v3", "v6", "v14", "baseline", "DNS", "TPR", "AUC")


@pytest.fixture(scope="module")
def frozen():
    if not engine.ready():
        pytest.skip("the frozen detectors are not stored on this computer")
    fv14 = watch.v14_model()
    if fv14 is None:
        pytest.skip("the final system v14 is not stored on this computer")
    return engine.detectors(), fv14


def make(root, rows, frozen, label="campus", broken=0):
    root.mkdir(parents=True, exist_ok=True)
    p = root / "copie.log"
    p.write_text("".join(srv.bind_line(*r) + "\n" for r in rows) + "garbled line\n" * broken, encoding="utf-8")
    server.run_once(server.folder(label, root), dnslog.Follower(p, "bind"), *frozen)


@pytest.fixture(scope="module")
def attacked(tmp_path_factory, frozen):
    """Three PCs over 27 hours: 192.0.2.20 had a fast theft at hour 25, 192.0.2.30 hides data in words at hour 26."""
    root = tmp_path_factory.mktemp("central")
    make(root, srv.traffic(), frozen, broken=2)
    return root


@pytest.fixture
def root_at(monkeypatch):
    monkeypatch.setattr(log, "LIVE", log.LIVE)                    # restored after the test

    def use(root):
        log.use_root(root)
    return use


def accueil(source="Serveur DNS central"):
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    next(r for r in at.sidebar.radio if r.label == "Regarder").set_value(source).run()
    assert not at.exception, at.exception
    return at


def shown(at):
    return html.unescape(" ".join(str(e.value) for k in ("markdown", "caption", "info", "text") for e in at.get(k)
                                  if not str(e.value).lstrip().startswith("<style")))


def test_accueil_names_the_attacked_pc_and_lists_every_pc(attacked, root_at):
    root_at(attacked)
    text = shown(accueil())
    # NOW is the last hour: the fast theft (hour 25) and the words theft (hour 26) are both in it
    assert "Attaque détectée sur le poste 192.0.2.20 (poste-002) et 1 autre poste" in text
    assert "Quel PC" in text and "Vérifier le poste 192.0.2.20 (poste-002)" in text
    for pc in ("192.0.2.10 (poste-001)", "192.0.2.20 (poste-002)", "192.0.2.30 (poste-003)"):
        assert pc in text
    n = sum(1 for _ in srv.traffic())
    assert f"Serveur central « campus » : {n:,} requêtes lues".replace(",", " ") + ", 3 postes, 2 lignes illisibles." in text
    assert not [w for w in JARGON if re.search(rf"\b{re.escape(w)}\b", text, re.I)]


def test_the_state_of_each_pc_comes_from_its_own_scorer(attacked, root_at):
    root_at(attacked)
    _, pcs = central.read("campus")
    assert [(p["label"], p["state"]) for p in pcs] == [("poste-002", "ATTACK"), ("poste-003", "ATTACK"), ("poste-001", "SAFE")]
    lit = {p["label"]: {d["name"]: d["level"] for d in p["detectors"]} for p in pcs}
    assert lit["poste-002"][names.RAPIDE] == "red" and lit["poste-003"][names.DEGUISEMENT] == "red"
    assert set(lit["poste-001"].values()) == {"idle"}
    counts, where, dets = central.scene("campus")                          # the scene shows the first attacked PC
    assert counts.get("MALICIOUS") and "192.0.2.20 (poste-002)" in where
    assert {d["name"]: d["level"] for d in dets}[names.RAPIDE] == "red"


def test_the_scene_follows_the_central_server(attacked, root_at, monkeypatch):
    root_at(attacked)
    monkeypatch.setattr(monitor.st, "session_state", {"source": monitor.CENTRAL, "page": "Accueil"})
    counts, where, dets = monitor.latest()
    assert counts.get("MALICIOUS") and where.startswith("serveur campus")


def test_while_every_pc_learns_accueil_says_so(tmp_path, frozen, root_at):
    rows = [r for r in srv.traffic() if r[0] < srv.T0 + 3 * 3600]                # three hours only
    make(tmp_path, rows, frozen)
    root_at(tmp_path)
    text = shown(accueil())
    assert "Apprentissage en cours" in text and f"{names.RAPIDE} protège déjà" in text
    assert "Encore environ 21 h" in text or "Encore environ 22 h" in text


def test_without_a_server_log_accueil_says_so(tmp_path, root_at):
    root_at(tmp_path)
    text = shown(accueil())
    assert "Aucun serveur central n'est lu sur cet ordinateur" in text


def test_ce_poste_keeps_working(tmp_path, root_at):
    root_at(tmp_path)
    assert "Aucun journal en direct sur cet ordinateur" in shown(accueil("Ce poste"))


@pytest.mark.parametrize("page", ["Live Monitor", "Alerts & Hosts"])
def test_the_expert_pages_open_the_central_server(page, attacked, root_at):
    root_at(attacked)
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    at.sidebar.toggle[0].set_value(True).run()
    at.sidebar.radio[0].set_value(page).run()
    next(r for r in at.radio if r.label == "Traffic").set_value(monitor.CENTRAL).run()
    assert not at.exception, at.exception
    pc = next(s for s in at.selectbox if s.label == "PC")
    assert pc.value.startswith("192.0.2.20 (poste-002)") and len(pc.options) == 3
    assert "Each PC is judged alone" in " ".join(str(c.value) for c in at.caption)


@pytest.mark.parametrize("page", ["Live Monitor", "Alerts & Hosts"])
def test_the_expert_pages_open_without_a_server(page, tmp_path, root_at):
    root_at(tmp_path)
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    at.sidebar.toggle[0].set_value(True).run()
    at.sidebar.radio[0].set_value(page).run()
    next(r for r in at.radio if r.label == "Traffic").set_value(monitor.CENTRAL).run()
    assert not at.exception and any("No central DNS server log" in str(i.value) for i in at.info)
