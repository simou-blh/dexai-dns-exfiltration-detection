"""The CLOSED DNS-tunnel lab is prepared correctly and stays closed (docs/blind_test_protocol_v11.md).
These tests read the lab files; they start no container and generate no traffic."""
import io
from pathlib import Path

import pandas as pd
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"


def compose():
    return yaml.safe_load((LAB / "docker-compose.yml").read_text(encoding="utf-8"))


def test_the_lab_network_is_internal_and_publishes_no_port():
    c = compose()
    assert c["networks"]["labnet"]["internal"] is True
    for name, svc in c["services"].items():
        assert "ports" not in svc, f"{name} publishes a port; the lab must stay closed"
    text = (LAB / "resolver" / "named.conf").read_text()
    assert "forwarders {};" in text and "allow-recursion { 10.53.0.0/24; }" in text


def test_the_collector_records_no_payload_or_answer_content():
    src = (LAB / "collector" / "collect.py").read_text(encoding="utf-8")
    header = [h.strip() for h in src.split('["ts", "src"')[0:1]]  # smoke: file mentions the fixed columns
    assert '"ts", "src", "qname", "qtype", "rcode", "size"' in src
    for bad in ("payload", "answer", "rdata", "content"):
        assert f'"{bad}"' not in src


def test_every_required_tool_and_variant_is_scheduled():
    runs = yaml.safe_load((LAB / "infected" / "schedule.yml").read_text())["runs"]
    tools = {r["tool"] for r in runs}
    assert {"iodine", "dnscat2", "dns2tcp", "ozymandns", "dnsshell", "words"} <= tools
    modes = {r["mode"] for r in runs}
    assert {"fast", "per_min", "per_10min", "burst", "repeat_16", "repeat_64", "words"} <= modes


def test_the_loader_keeps_only_safe_fields_and_tags_roles():
    from src.data.build_lab_events import load_log
    sample = ("ts,src,qname,qtype,rcode,size\n"
              "1000,10.53.0.11,aGVsbG8.io.lab.test,TXT,NOERROR,120\n"
              "1001,10.53.0.12,www.lab.test,A,NOERROR,48\n"
              "1002,10.53.0.12,zzzz.probe.lab.test,A,NXDOMAIN,0\n"
              "1003,10.53.0.12,,A,,\n")
    d = load_log(io.StringIO(sample))
    assert list(d.columns) == ["ts", "src_id", "role", "name", "qtype", "rcode", "size"]
    assert len(d) == 3 and set(d["role"]) == {"infected", "benign"}
    assert d["name"].str.islower().all()


def test_the_manifest_reader_builds_run_windows():
    from src.data.build_lab_events import load_manifest
    lines = ['{"event":"start"}',
             '{"event":"run_begin","run":1,"tool":"iodine","mode":"fast","subzone":"io","ts":100.0}',
             '{"event":"run_begin","run":2,"tool":"words","mode":"words","subzone":"w","ts":400.0}',
             '{"event":"done","ts":700.0}']
    p = ROOT / "results" / "tables" / "_lab_manifest_test.jsonl"
    p.write_text("\n".join(lines), encoding="utf-8")
    try:
        m = load_manifest(p)
        assert m["window_end"].tolist() == [400.0, 700.0] and m["tool"].tolist() == ["iodine", "words"]
    finally:
        p.unlink()


def test_the_v11_protocol_states_the_targets_and_the_limitation():
    t = (ROOT / "docs" / "blind_test_protocol_v11.md").read_text(encoding="utf-8")
    assert "internal: true" in t and "own_capture_v2" in t and "weak evidence" in t
    assert "under 1%" in t and "80%" in t and "wildcard probe is not alerted" in t
    for feature in ("qtype mix", "NXDOMAIN", "response size"):
        assert feature in t


PINS = {
    "dnscat2":   ("github.com/iagox86/dnscat2",    "42f8d783488836c0e24ff25571684170be0a0cc2"),
    "ozymandns": ("github.com/janprunk/ozymandns", "f5f3b2990d6eb3410c12ba5a5c7116cb152245ec"),
    "dnsshell":  ("github.com/sensepost/DNS-Shell", "32f43d41d4299196d2e9feee968f6f8805a8a6bd"),
}


def test_all_six_tools_are_installed_by_the_build_files():
    c2, inf = (LAB / "c2" / "Dockerfile").read_text(), (LAB / "infected" / "Dockerfile").read_text()
    # iodine and dns2tcp come from Debian, in both images
    for img in (c2, inf):
        assert "iodine" in img and "dns2tcp" in img
    # the three cloned tools appear with their repo AND a pinned 40-hex commit in both images
    import re
    for name, (repo, sha) in PINS.items():
        assert re.fullmatch(r"[0-9a-f]{40}", sha)
        for img, where in ((c2, "c2"), (inf, "infected")):
            assert repo in img, f"{name} repo missing from {where} Dockerfile"
            assert sha in img, f"{name} pinned commit missing from {where} Dockerfile"
        assert "checkout" in c2 and "checkout" in inf       # pinned to the SHA, not a floating branch


def test_the_build_actually_builds_each_cloned_tool():
    c2, inf = (LAB / "c2" / "Dockerfile").read_text(), (LAB / "infected" / "Dockerfile").read_text()
    assert "bundle install" in c2                       # dnscat2 ruby server
    assert "make -C /opt/dnscat2/client" in inf         # dnscat2 C client
    assert "glance.c" in c2 and "glance.c" in inf        # ozymandns compiled
    assert "get-pip.py" in c2 and "DNS-shell.py" in (LAB / "c2" / "servers.sh").read_text()


def test_every_scheduled_tool_can_be_driven():
    """Each real tool is either a Debian/clone binary wired in run_client, or (DNS-Shell) a documented shape."""
    runner = (LAB / "infected" / "run_client.py").read_text()
    for tool in ("iodine", "dns2tcp", "dnscat2", "ozymandns"):
        assert tool in runner
    assert "dnsshell_name" in runner and "cmd" in runner        # DNS-Shell client leg reproduced on-wire
