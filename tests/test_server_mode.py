"""Central DNS server mode: the queries of a BIND log copy are grouped by client and each client goes,
on its own, through the same frozen scorer as the offline path. The address is only the name of a group.
Synthetic .test traffic and documentation addresses (RFC 5737) only; the real data/live is never used."""
import io
import json

import numpy as np
import pandas as pd
import pytest

from dashboard import names, verdict
from src.live import dnslog, engine, log, reader, rehearse, server, watch
from src.v4.longwin import HOUR

T0 = rehearse.T0
HOURS = 27                                   # 24 hours of baseline, then three judged hours
PCS = {"192.0.2.10": [], "192.0.2.20": [(25, rehearse.rapide)], "192.0.2.30": [(26, rehearse.deguisement)]}
COLS = ["domain", "hour", names.RAPIDE, names.DEGUISEMENT, names.PATIENT, "decision"]


def traffic(pcs=PCS, seed=1):
    """(ts, client, name, qtype) of every PC: ordinary hours, plus the attacks of that PC."""
    rows = []
    for i, (addr, plan) in enumerate(pcs.items()):
        rng = np.random.default_rng(seed + i)
        for h in range(HOURS):
            hour = rehearse.normal(rng, h)[::5] + [r for hh, gen in plan if hh == h for r in gen(rng, h)]
            rows += [(T0 + t + 0.001 * k % 1, addr, n, q) for k, (t, n, q) in enumerate(hour)]
    return sorted(rows)


def bind_line(ts, addr, name, qtype):
    t = pd.Timestamp(ts, unit="s", tz="UTC")
    return (f"{t.strftime('%d-%b-%Y %H:%M:%S')}.{t.microsecond // 1000:03d} client @0x7f8b2c00b2a8 {addr}#40211 "
            f"({name}): query: {name} IN {qtype} +E(0)K (192.0.2.53)")


def bind_log(path, rows):
    path.write_text("".join(bind_line(*r) + "\n" for r in rows), encoding="utf-8")


def ms(rows):
    return [(round(t, 3), a, n, q) for t, a, n, q in rows]               # BIND writes milliseconds


@pytest.fixture(scope="module")
def frozen():
    if not engine.ready():
        pytest.skip("the frozen detectors are not stored on this computer")
    fv14 = watch.v14_model()
    if fv14 is None:
        pytest.skip("the final system v14 is not stored on this computer")
    return engine.detectors(), fv14


def serve(tmp_path, rows, frozen):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / "queries.log"
    bind_log(p, rows)
    d = server.folder("dns-test", tmp_path / "live")
    s = server.run_once(d, dnslog.Follower(p, "bind"), *frozen)
    return d, s


def units_of(d, label):
    u = json.loads((server.poste(d, label) / "decisions.json").read_text(encoding="utf-8"))["v14_units"]
    return pd.DataFrame(u, columns=COLS).sort_values(["domain", "hour"]).reset_index(drop=True)


def offline(rows, addr, frozen):
    """The offline path: a CSV with the same queries, read by the upload reader, then the frozen v14."""
    csv = pd.DataFrame(ms(rows), columns=["ts", "src", "name", "qtype"]).to_csv(index=False).encode()
    ev = reader.read_csv(io.BytesIO(csv))
    units, _ = verdict.score(ev[ev["src"] == addr], *frozen)
    return units[COLS].sort_values(["domain", "hour"]).reset_index(drop=True)


def test_each_pc_gets_its_own_log_without_its_address(tmp_path):
    rows = traffic()
    p = tmp_path / "queries.log"
    bind_log(p, rows)
    d = server.folder("dns-test", tmp_path)
    got = server.ingest(d, dnslog.Follower(p, "bind"))
    clients = server.clients_of(d)
    assert clients == {"192.0.2.10": "poste-001", "192.0.2.20": "poste-002", "192.0.2.30": "poste-003"}
    assert sum(got.values()) == len(rows)
    for addr, label in clients.items():
        text = "".join(f.read_text(encoding="utf-8") for f in log.files(server.poste(d, label)))
        assert text.splitlines()[0] == "ts,name,qtype" and addr not in text and "192.0.2" not in text
        assert len(text.splitlines()) - 1 == sum(a == addr for _, a, _, _ in rows)


def test_two_equal_questions_in_the_same_instant_are_both_kept(tmp_path):
    p = tmp_path / "queries.log"
    bind_log(p, [(T0, "192.0.2.10", "www.portail.test", "A"), (T0, "192.0.2.10", "www.portail.test", "A"),
                 (T0, "192.0.2.10", "www.portail.test", "AAAA")])
    d = server.folder("dns-test", tmp_path)
    server.ingest(d, dnslog.Follower(p, "bind"))
    assert len(log.read(server.poste(d, "poste-001"), dedupe=False)) == 3


def test_a_restart_reads_on_where_it_stopped(tmp_path):
    rows = traffic()[:500]
    p = tmp_path / "queries.log"
    bind_log(p, rows[:300])
    d = server.folder("dns-test", tmp_path)
    server.ingest(d, server.follower(d, p, "bind"))
    with open(p, "a", encoding="utf-8") as h:
        h.write("".join(bind_line(*r) + "\n" for r in rows[300:]))
    server.ingest(d, server.follower(d, p, "bind"))                       # a new process, the saved position
    total = sum(len(log.read(server.poste(d, n), dedupe=False)) for n in server.clients_of(d).values())
    assert total == 500


def test_the_server_path_gives_the_same_v14_decisions_as_the_offline_path(tmp_path, frozen):
    rows = traffic()
    d, s = serve(tmp_path, rows, frozen)
    assert s["counts"]["queries"] == len(rows) and s["counts"]["unreadable"] == 0
    seen = set()
    for addr, label in server.clients_of(d).items():
        mine = units_of(d, label)
        pd.testing.assert_frame_equal(mine, offline(rows, addr, frozen), check_dtype=False)
        seen |= set(mine["decision"])
        st = json.loads((server.poste(d, label) / "status.json").read_text(encoding="utf-8"))
        assert not st["learning"] and st["baseline_hours"] == watch.BASE_HOURS
    assert "MALICIOUS" in seen and "BENIGN" in seen                       # the comparison covers alerts too


def test_the_address_is_only_a_label_and_never_changes_a_decision(tmp_path, frozen):
    rows = traffic()
    other = {"192.0.2.10": "2001:db8::77", "192.0.2.20": "198.51.100.9", "192.0.2.30": "203.0.113.200"}
    d1, _ = serve(tmp_path / "a", rows, frozen)
    d2, _ = serve(tmp_path / "b", [(t, other[a], n, q) for t, a, n, q in rows], frozen)
    for label in ("poste-001", "poste-002", "poste-003"):
        pd.testing.assert_frame_equal(units_of(d1, label), units_of(d2, label))


def test_an_unreadable_line_in_the_server_log_is_counted_and_the_rest_is_judged(tmp_path):
    p = tmp_path / "queries.log"
    good = [bind_line(T0 + i, "192.0.2.10", f"h{i}.portail.test", "A") for i in range(5)]
    p.write_text("\n".join(good[:2] + ["\x00\x01 broken", good[2][:35]] + good[2:]) + "\n", encoding="utf-8")
    d = server.folder("dns-test", tmp_path)
    f = dnslog.Follower(p, "bind")
    server.ingest(d, f)
    s = server.summary(d, f)
    assert s["counts"]["queries"] == 5 and s["counts"]["unreadable"] == 2
    assert [c["label"] for c in s["clients"]] == ["poste-001"] and s["file"] == "queries.log"


def test_server_folders_are_not_listed_as_a_single_pc(tmp_path, monkeypatch):
    monkeypatch.setattr(log, "LIVE", log.LIVE)
    log.use_root(tmp_path)
    p = tmp_path / "copy.log"
    bind_log(p, [(T0, "192.0.2.10", "www.portail.test", "A")])
    d = server.folder("dns-test")
    f = dnslog.Follower(p, "bind")
    server.ingest(d, f)
    server.summary(d, f)
    assert log.labels() == [] and server.labels() == ["dns-test"]
