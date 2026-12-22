"""The lab v2 loader (src/data/build_lab_v2_events.py) parses the header-less parallel-lab capture:
roles by subnet, safe fields only, qtype normalised, and the 31-run manifest with its 6 not-measured
runs. Pure parsing tests on synthetic rows; they start no container and read no real capture."""
import io
import json

import pandas as pd

from src.data.build_lab_v2_events import load_events, load_runs, role_of


SAMPLE = (
    "1000,10.53.1.11,ABc.Payload.r03.test,NULL,,\n"            # infected, NULL qtype (iodine), mixed case
    "1001,10.53.1.14,q.r08.test.,TXT,NOERROR,120\n"            # infected, trailing dot stripped
    "1002,10.53.2.11,img.news.b1.test,A,NOERROR,48\n"          # benign
    "1003,10.53.2.12,www.b2.test,a,NOERROR,48\n"               # benign, lower-case qtype -> A
    "1004,10.53.0.2,resolver.internal,A,NOERROR,40\n"          # neither subnet -> other
    "999,10.53.1.12,early.r16.test,TXT,,\n"                    # out-of-order ts, sorts first
    "1005,10.53.1.13,,A,,\n"                                   # empty name -> dropped
)


def test_roles_by_subnet():
    assert role_of("10.53.1.11") == "infected"
    assert role_of("10.53.1.14") == "infected"
    assert role_of("10.53.2.12") == "benign"
    assert role_of("10.53.0.2") == "other"
    assert role_of("8.8.8.8") == "other"


def test_load_events_fields_roles_qtype_and_sort():
    d = load_events(io.StringIO(SAMPLE))
    assert list(d.columns) == ["ts", "src", "role", "name", "qtype"]
    assert len(d) == 6                                   # the empty-name row is dropped
    assert d["ts"].tolist() == sorted(d["ts"].tolist())  # sorted by ts (999 first)
    assert d["ts"].iloc[0] == 999.0
    # roles
    assert set(d["role"]) == {"infected", "benign", "other"}
    assert (d.loc[d["src"] == "10.53.0.2", "role"] == "other").all()
    # names lower-cased, trailing dot stripped
    assert d["name"].str.islower().all()
    assert "q.r08.test" in set(d["name"]) and "q.r08.test." not in set(d["name"])
    # qtype upper-cased; NULL kept; lower 'a' -> 'A'
    qt = dict(zip(d["name"], d["qtype"]))
    assert qt["abc.payload.r03.test"] == "NULL"
    assert qt["www.b2.test"] == "A"


def test_load_events_keeps_no_unsafe_field():
    d = load_events(io.StringIO(SAMPLE))
    for bad in ("rcode", "size", "qname", "payload", "answer"):
        assert bad not in d.columns


def _manifest_lines():
    """31 runs: run_begin + run_end each; 6 marked not_measured (dns2tcp r04-06, ozymandns r10-12)."""
    nm_runs = {4, 5, 6, 10, 11, 12}
    lines = ['{"event":"client_start","client_id":"client1","ts":0.0}']
    t = 100.0
    for run in range(1, 32):
        dom = f"r{run:02d}.test"
        tool = "dns2tcp" if run in {4, 5, 6} else "ozymandns" if run in {10, 11, 12} else "words"
        nm = run in nm_runs
        lines.append(json.dumps({"event": "run_begin", "run": run, "client_id": "client1",
                                 "tool": tool, "mode": "fast", "qtype": "TXT", "kind": "word_txt",
                                 "emulated": True, "domain": dom, "ts": t}))
        lines.append(json.dumps({"event": "run_end", "run": run, "client_id": "client1",
                                 "tool": tool, "mode": "fast", "qtype": "TXT", "kind": "word_txt",
                                 "emulated": True, "not_measured": nm, "domain": dom,
                                 "duration": 60, "ts": t + 60.0}))
        t += 120.0
    lines.append('{"event":"client_done","client_id":"client1","ts":9999.0}')
    return lines


def test_load_runs_maps_31_runs_and_6_not_measured(tmp_path):
    p = tmp_path / "manifest.jsonl"
    p.write_text("\n".join(_manifest_lines()), encoding="utf-8")
    runs = load_runs(p)
    assert len(runs) == 31
    assert runs["run"].tolist() == list(range(1, 32))
    assert int(runs["not_measured"].sum()) == 6
    assert set(runs.loc[runs["not_measured"], "run"]) == {4, 5, 6, 10, 11, 12}
    assert set(runs.loc[runs["not_measured"], "tool"]) == {"dns2tcp", "ozymandns"}
    # window_begin from run_begin, window_end from run_end, begin < end
    assert (runs["window_begin"] < runs["window_end"]).all()
    assert runs["domain"].iloc[0] == "r01.test" and runs["domain"].iloc[-1] == "r31.test"


def test_load_runs_window_begin_falls_back_without_run_begin(tmp_path):
    lines = [json.dumps({"event": "run_end", "run": 1, "tool": "iodine", "mode": "fast",
                         "domain": "r01.test", "duration": 480, "ts": 1000.0})]
    p = tmp_path / "m.jsonl"
    p.write_text("\n".join(lines), encoding="utf-8")
    runs = load_runs(p)
    assert len(runs) == 1
    assert runs["window_begin"].iloc[0] == 1000.0 - 480     # ts - duration when no run_begin
    assert runs["window_end"].iloc[0] == 1000.0
