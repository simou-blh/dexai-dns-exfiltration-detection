"""The central DNS server demo lab (lab/docker-compose.server.yml) is closed: internal network, no port,
no upstream, .test names only, and the attacker's data is random bytes. These tests read files only;
they start no container."""
import re
from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parents[1] / "lab"


def compose():
    return yaml.safe_load((LAB / "docker-compose.server.yml").read_text(encoding="utf-8"))


def test_the_network_is_internal_and_no_service_publishes_a_port():
    c = compose()
    assert c["networks"]["dnsnet"]["internal"] is True
    for name, svc in c["services"].items():
        assert "ports" not in svc, f"{name} publishes a port; the lab must stay closed"
        assert svc.get("network_mode", "none") == "none", f"{name} must use dnsnet or no network at all"
        nets = set((svc.get("networks") or {}))
        assert nets <= {"dnsnet"}, name


def test_one_server_four_normal_clients_and_one_attacker():
    s = compose()["services"]
    pcs = [k for k in s if k.startswith("pc")]
    assert "dns" in s and len(pcs) == 5
    attackers = [k for k in pcs if "attack.py" in " ".join(s[k].get("command", []))]
    assert attackers == ["pc5"]
    assert all(s[k]["dns"] == ["10.55.0.2"] for k in pcs)


def test_the_server_has_no_upstream_logs_queries_and_serves_only_test():
    conf = (LAB / "resolver" / "named_server.conf").read_text(encoding="utf-8")
    assert "forwarders {};" in conf and "allow-recursion { 10.55.0.0/24; }" in conf and "category queries" in conf
    assert re.findall(r'zone "([^"]+)"', conf) == ["test"]
    zone = (LAB / "resolver" / "db.server.test").read_text(encoding="utf-8")
    names = re.findall(r"^([^\s;$@]\S*)", zone, re.M)
    assert names and all(n.rstrip(".").endswith(".test") for n in names)
    text = (LAB / "docker-compose.server.yml").read_text(encoding="utf-8")
    domains = re.findall(r"DOMAINS=([^\"\]]+)", text)
    assert domains and all(d.endswith(".test") for ds in domains for d in ds.split(","))


def test_the_attacker_sends_random_bytes_under_exfil_test_only():
    src = (LAB / "attacker" / "attack.py").read_text(encoding="utf-8")
    assert "os.urandom" in src and ".exfil.test" in src
    assert "open(" in src and not re.search(r"open\((?!OUT|batch)", src)       # it reads no file of its own
