"""Generate the parallel closed-lab infrastructure for the v14 adoption test from schedule_v3.yml.

Emits (all under lab/):
- resolver/db.test        : authoritative '.test' TLD zone -- delegations (NS+glue) for the real-tool
                            domains to their per-domain server containers; wildcard A/TXT for the
                            emulated (word/dnsshell) and benign domains so queries resolve and are logged.
- resolver/named_v3.conf  : BIND config, recursion for the lab subnet only, NO forwarders (closed).
- c2/serve_one.sh         : generic per-domain tunnel-server entrypoint (TOOL, DOMAIN env).
- docker-compose.v3.yml   : resolver, collector, 4 infected clients, 2 benign, one server container per
                            real-tool domain (own IP, own :53 -- no port clash). internal network only.

CLOSED lab: the network is internal:true and no service publishes a port. Nothing is scored here.

    python lab/gen_lab_v3.py
"""
from pathlib import Path

import yaml

LAB = Path(__file__).parent
SCHED = LAB / "infected" / "schedule_v3.yml"
REAL_TOOLS = {"iodine", "dns2tcp", "dnscat2", "ozymandns"}   # need a real server; dnsshell/words are emulated
NET = "10.53.0.0/16"


def load():
    s = yaml.safe_load(SCHED.read_text())
    runs = [r for c in s["clients"].values() for r in c["runs"]]
    tool_domains = [(r["tool"], r["domain"]) for r in runs if r["tool"] in REAL_TOOLS]
    emulated_domains = sorted({r["domain"] for r in runs if r["tool"] not in REAL_TOOLS})
    benign_domains = sorted({d for bn, b in s["benign"].items() if bn != "note" for d in b["domains"]})
    return s, sorted(set(tool_domains)), emulated_domains, benign_domains


def server_ip(i):            # per-domain server containers: 10.53.3.N
    return f"10.53.3.{10 + i}"


def db_test(tool_domains, emulated_domains, benign_domains):
    L = ["$TTL 60", "@ IN SOA ns.test. admin.test. (1 3600 600 86400 60)", "@ IN NS ns.test.",
         "ns.test. IN A 10.53.0.2", ""]
    L.append("; real-tool domains: delegated to their own server container (NS + glue A)")
    for i, (tool, dom) in enumerate(tool_domains):
        label = dom[:-5]                     # strip '.test'
        L.append(f"{label} IN NS ns-{label}.test.")
        L.append(f"ns-{label}.test. IN A {server_ip(i)}        ; {tool}")
    L.append("")
    L.append("; emulated (word/dnsshell) + benign domains: answered here so queries resolve and are logged")
    for dom in emulated_domains + benign_domains:
        label = dom[:-5]
        L.append(f"*.{label} IN A 10.53.0.9")
        L.append(f"*.{label} IN TXT \"lab\"")
        L.append(f"{label} IN A 10.53.0.9")
    return "\n".join(L) + "\n"


def named_conf():
    return """options {
    directory "/var/cache/bind";
    recursion yes;
    allow-recursion { 10.53.0.0/16; };    // lab only
    allow-query { 10.53.0.0/16; };
    dnssec-validation no;
    listen-on { any; };
    listen-on-v6 { none; };
    forwarders {};                         // closed lab: no upstream, no egress
};
logging {
    channel qlog {
        file "/var/log/dexguarddz/queries.log" versions 3 size 100m;
        print-time yes;
        severity info;
    };
    category queries { qlog; };
};
zone "test" {
    type master;
    file "/etc/bind/db.test";
};
"""


def serve_one():
    return """#!/bin/sh
# Per-domain tunnel server for the CLOSED lab. One container per (tool, domain); each binds :53 on its own
# container IP, so there is no port clash between tools. Env: TOOL, DOMAIN. Random payload stays in the lab.
set -eu
PASS=labtest
case "$TOOL" in
  iodine)
    exec iodined -f -c -P "$PASS" 10.52.0.1 "$DOMAIN" ;;
  dns2tcp)
    # echo backend on 127.0.0.1:7 for the 'echo' resource (so the tunnel returns data, like a real transfer)
    perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(LocalAddr=>"127.0.0.1",LocalPort=>7,Listen=>5,Proto=>"tcp",ReuseAddr=>1);while($c=$s->accept){while(<$c>){print $c $_}}' &
    printf 'listen = 0.0.0.0\\nport = 53\\nuser = root\\nkey = %s\\ndomain = %s\\nresources = echo:127.0.0.1:7\\n' "$PASS" "$DOMAIN" > /tmp/d.conf
    dns2tcpd -d 1 -f /tmp/d.conf &        # NOT -F: foreground mode busy-loops at 100%% CPU on bullseye
    exec sleep infinity ;;                # keep the container (PID 1) alive; dns2tcpd runs in the background
  dnscat2)
    # --security=open: allow the unencrypted client (else the server rejects it: "requires an encrypted connection")
    exec ruby /opt/dnscat2/server/dnscat2.rb --dns "domain=$DOMAIN,host=0.0.0.0" --secret "$PASS" --security=open --no-cache ;;
  ozymandns)
    mkdir -p /srv/ozy; head -c 65536 /dev/urandom | base64 > /srv/ozy/payload
    exec perl /opt/ozymandns/nomde.pl -i 10.53.0.9 -f /srv/ozy/payload "$DOMAIN" ;;
  *) echo "unknown TOOL $TOOL" >&2; exit 2 ;;
esac
"""


LOG = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}   # cap logs, never fill disk


def compose(s, tool_domains, benign):
    # ONE shared image per role (server / infected / benign), built once and reused, to keep the disk small.
    svc = {}
    svc["resolver"] = {"build": {"context": "./resolver", "dockerfile": "Dockerfile.v3"},
                       "image": "dexguarddz-lab-v3-resolver", "container_name": "dexguarddz-lab-resolver",
                       "networks": {"labnet": {"ipv4_address": "10.53.0.2"}}, "logging": LOG,
                       "volumes": ["labdata:/var/log/dexguarddz"]}
    svc["collector"] = {"build": "./collector", "image": "dexguarddz-lab-v3-collector",
                        "container_name": "dexguarddz-lab-collector",
                        "networks": {"labnet": {"ipv4_address": "10.53.0.4"}}, "logging": LOG,
                        "volumes": ["labdata:/var/log/dexguarddz", "./out:/out"], "depends_on": ["resolver"]}
    servers = []
    for i, (tool, dom) in enumerate(tool_domains):
        name = f"srv-{dom[:-5]}"
        servers.append(name)
        svc[name] = {"image": "dexguarddz-lab-v3-server",          # one shared server image for all 12 containers
                     "container_name": f"dexguarddz-lab-{name}", "entrypoint": ["/opt/serve_one.sh"],
                     "environment": [f"TOOL={tool}", f"DOMAIN={dom}"],
                     "cap_add": ["NET_ADMIN"], "devices": ["/dev/net/tun"], "logging": LOG,
                     "networks": {"labnet": {"ipv4_address": server_ip(i)}}, "depends_on": ["resolver"]}
        if i == 0:                                            # build the shared server image once, here
            svc[name]["build"] = {"context": "./c2", "dockerfile": "Dockerfile"}
        if tool == "dnscat2":                                 # keep its console's stdin open (else EOF -> exit)
            svc[name]["stdin_open"] = True
            svc[name]["tty"] = True
    for j, (cid, c) in enumerate(s["clients"].items()):
        svc[cid] = {"image": "dexguarddz-lab-v3-infected",         # one shared infected image for all 4 clients
                    "container_name": f"dexguarddz-lab-{cid}",
                    "networks": {"labnet": {"ipv4_address": c["source_ip"]}},
                    "cap_add": ["NET_ADMIN"], "devices": ["/dev/net/tun"], "dns": ["10.53.0.2"], "logging": LOG,
                    "volumes": ["./infected/schedule_v3.yml:/opt/schedule_v3.yml:ro", "./out:/out"],
                    "environment": ["RESOLVER=10.53.0.2", f"CLIENT_ID={cid}", "SCHEDULE=/opt/schedule_v3.yml"],
                    "depends_on": ["resolver"] + servers}
        if j == 0:                                            # build the shared infected image once, here
            svc[cid]["build"] = "./infected"
    first_benign = True
    for bn, b in s["benign"].items():
        if bn == "note":
            continue
        svc[bn] = {"image": "dexguarddz-lab-v3-benign",            # one shared benign image for both benign clients
                   "container_name": f"dexguarddz-lab-{bn}",
                   "networks": {"labnet": {"ipv4_address": b["source_ip"]}}, "dns": ["10.53.0.2"], "logging": LOG,
                   "environment": [f"DOMAINS={','.join(b['domains'])}", f"QTYPES={','.join(b['qtypes'])}",
                                   f"RUN_SECONDS={s['meta']['expected_makespan_seconds']}"],
                   "depends_on": ["resolver"]}
        if first_benign:                                      # build the shared benign image once, here
            svc[bn]["build"] = "./benign"
            first_benign = False
    doc = {"name": "dexguarddz-lab-v3",
           "networks": {"labnet": {"internal": True, "ipam": {"config": [{"subnet": NET}]}}},
           "services": svc, "volumes": {"labdata": None}}
    return doc


def main():
    s, tool_domains, emulated_domains, benign_domains = load()
    (LAB / "resolver" / "db.test").write_text(db_test(tool_domains, emulated_domains, benign_domains), encoding="utf-8")
    (LAB / "resolver" / "named_v3.conf").write_text(named_conf(), encoding="utf-8")
    (LAB / "resolver" / "Dockerfile.v3").write_text(
        "FROM internetsystemsconsortium/bind9:9.18\n"
        "COPY named_v3.conf /etc/bind/named.conf\nCOPY db.test /etc/bind/db.test\n"
        "RUN mkdir -p /var/log/dexguarddz && chmod 0777 /var/log/dexguarddz /var/cache/bind\n", encoding="utf-8")
    sh = LAB / "c2" / "serve_one.sh"
    sh.write_text(serve_one(), encoding="utf-8", newline="\n")      # LF only: a CRLF shebang breaks exec
    doc = compose(s, tool_domains, benign_domains)
    (LAB / "docker-compose.v3.yml").write_text(
        "# GENERATED by lab/gen_lab_v3.py from infected/schedule_v3.yml. CLOSED lab: internal network, no\n"
        "# published ports. One server container per real-tool domain (own IP, own :53). Nothing scored here.\n"
        + yaml.safe_dump(doc, sort_keys=False, default_flow_style=False), encoding="utf-8")
    print(f"tool-domain server containers: {len(tool_domains)}")
    for i, (t, d) in enumerate(tool_domains):
        print(f"  {d} -> {t} @ {server_ip(i)}")
    print(f"emulated domains answered by resolver: {len(emulated_domains)}; benign: {benign_domains}")
    print("wrote resolver/db.test, resolver/named_v3.conf, resolver/Dockerfile.v3, c2/serve_one.sh, docker-compose.v3.yml")


if __name__ == "__main__":
    main()
