"""Central DNS server mode: follow a COPY of a DNS server's query log and judge every client PC on its own.

DexGuardDz never talks to the DNS server, never blocks and never answers. It reads a copy of the query log
(BIND first; dnsmasq and Unbound too, see src.live.dnslog) and keeps only the time, the client address,
the name and the query type of each query. The queries are grouped by client address, and each client
gets its own rotating log, exactly the log a "Ce poste" source has (time, name, query type: the address
is not in it). Each client log then goes through the very same scorer as a "Ce poste" source
(src.live.watch.run_once): frozen v3 (Rapide) from the first query, its own 24-hour baseline for v6
(Patient), then the frozen v14 (DexGuardDz). No retraining, no threshold change, no new feature.

The client address is only the name of a group. The scorer sees a folder label (poste-001, ...) as the
source, and the only place the address is written is clients.json, so that the dashboard can say which
PC it is. Clients behind NAT or behind another resolver appear as ONE client: see docs/DEPLOYMENT.md.

    python -m src.live.server <copy of the query log> --label <name> [--kind bind|dnsmasq|unbound]
                              [--tz UTC] [--year 2026] [--every 60] [--once]

Layout (under data/live, git-ignored; or another root via --live-root):
    serveur/<label>/follower.json     where the reader is in the copied log, and its counts
    serveur/<label>/clients.json      client address -> poste-NNN, in order of first query
    serveur/<label>/status.json       the counts and the list of PCs, for the dashboard
    serveur/<label>/postes/poste-NNN/ the log, decisions.json and status.json of one PC
"""
import argparse
import json
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from src.live import dnslog, engine, log, watch

SERVERS = "serveur"
POSTES = "postes"


def folder(label, root=None):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", label):
        raise ValueError("a label has only small letters, digits and hyphens")
    return Path(log.LIVE if root is None else root) / SERVERS / label


def labels(root=None):
    """Central servers that have been read at least once."""
    base = Path(log.LIVE if root is None else root) / SERVERS
    return sorted(p.name for p in base.iterdir() if (p / "status.json").exists()) if base.exists() else []


def _read_json(p, default):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def clients_of(d):
    return _read_json(Path(d) / "clients.json", {})


def poste(d, name):
    return Path(d) / POSTES / name


def follower(d, path, kind, tz="UTC", year=None):
    """The reader of this server's log, where it stopped last time if the same file is still followed."""
    s = _read_json(Path(d) / "follower.json", None)
    if s and Path(s["path"]) == Path(path) and s["kind"] == kind:
        return dnslog.Follower.load(s)
    return dnslog.Follower(Path(path), kind, tz, year)


def group(queries, clients):
    """{poste label: [(ts, name, qtype), ...]}; a new client address gets the next poste-NNN."""
    out = defaultdict(list)
    for q in queries:
        name = clients.setdefault(q.client, f"poste-{len(clients) + 1:03d}")
        out[name].append((q.ts, q.name, q.qtype))
    return dict(out)


def ingest(d, f):
    """Read what is new in the copied log and append each client's queries to its own log.
    Returns {poste label: number of new queries}. The position is saved after the logs are written."""
    d = Path(d)
    clients = clients_of(d)
    new = group(f.poll(), clients)
    for name, rows in new.items():
        log.append(rows, poste(d, name))
    watch.write(d / "clients.json", clients)
    watch.write(d / "follower.json", f.state())
    return {k: len(v) for k, v in new.items()}


def score(d, names, det, fv14=None):
    """The same scorer as a "Ce poste" source, once per PC: {poste label: its status}. Every line of a
    server log is one query, so two equal questions in the same instant are both kept (dedupe=False)."""
    return {n: watch.run_once(poste(d, n), det, fv14, dedupe=False) for n in names}


def summary(d, f, statuses=None):
    """status.json of the server: the reader's counts and one line per PC. The state of each PC is read
    by the dashboard from that PC's own status.json."""
    d, clients = Path(d), clients_of(d)
    rows = []
    for addr, name in clients.items():
        s = statuses.get(name) if statuses and name in statuses else _read_json(poste(d, name) / "status.json", {})
        rows.append({"label": name, "address": addr, "queries": s.get("queries", 0), "learning": s.get("learning", True),
                     "baseline_hours": s.get("baseline_hours", 0), "last_query": s.get("last_query")})
    out = {"read_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "kind": f.kind, "file": f.path.name,
           "counts": vars(f.counts), "clients": rows}
    watch.write(d / "status.json", out)
    return out


def run_once(d, f, det, fv14=None):
    """One pass: read the copy, then score every PC that got new queries."""
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    changed = ingest(d, f)
    statuses = score(d, sorted(changed), det, fv14)
    return summary(d, f, statuses)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("log", help="a COPY of the DNS server's query log (never the server's own file)")
    p.add_argument("--label", required=True, help="a name for this server, e.g. dns-campus")
    p.add_argument("--kind", choices=dnslog.KINDS, default="bind")
    p.add_argument("--tz", default="UTC", help="the time zone the server writes its log in (BIND, dnsmasq)")
    p.add_argument("--year", type=int, help="dnsmasq and syslog lines have no year; default: the current one")
    p.add_argument("--live-root", help="another folder than data/live (a lab or a rehearsal)")
    p.add_argument("--every", type=int, default=60)
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    if a.live_root:
        log.use_root(a.live_root)
    d = folder(a.label)
    det, fv14 = engine.detectors(), watch.v14_model()
    if fv14 is None:
        print("Note: the final system v14 is not on this computer; scoring v3 and v6 only (Déguisement off).", flush=True)
    f = follower(d, a.log, a.kind, a.tz, a.year)
    print("Reading", f.path.name, "for", a.label, "- Ctrl+C ends it", flush=True)
    while True:
        s = run_once(d, f, det, fv14)
        c = s["counts"]
        print(s["read_at"], c["queries"], "queries,", c["unreadable"], "unreadable,", len(s["clients"]), "PCs", flush=True)
        if a.once:
            return
        time.sleep(max(a.every, 10))


if __name__ == "__main__":
    main()
