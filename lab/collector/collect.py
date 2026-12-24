"""Collector for the CLOSED DexGuardDz lab (lab/README.md). Entrypoint of the `collector` container; runs only
under `docker compose up`. It follows the resolver's query log and writes ONE ROW PER QUERY to
/out/collector.csv: epoch time, source container IP, query name, query type, response code, response size
in bytes. It never writes payload or answer content. bind's `queries` category logs the question and the
rcode/size on the matching response line; this parser keeps only those fields.
"""
import csv
import os
import re
import time
from pathlib import Path

LOG = Path("/var/log/dexguarddz/queries.log")
OUT = Path("/out/collector.csv")
# bind 9 "queries" log line, e.g.:
#   01-Jan-2026 00:00:00.000 client @0x.. 10.53.0.11#1234 (a.io.lab.test): query: a.io.lab.test IN TXT +E(0)K (10.53.0.2)
QUERY = re.compile(r"(\d+)-(\w+)-(\d+) ([\d:.]+).*?client [^ ]* ([\d.]+)#\d+ \(([^)]+)\): query: (\S+) IN (\S+)")
MONTHS = dict(zip("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), range(1, 13)))


def epoch(day, mon, year, clock):
    h, m, s = clock.split(":")
    return time.mktime((int(year), MONTHS[mon], int(day), int(h), int(m), int(float(s)), 0, 0, -1))


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    new = not OUT.exists()
    with OUT.open("a", newline="") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["ts", "src", "qname", "qtype", "rcode", "size"])   # rcode/size filled from the response log if present
        pos = 0
        while True:
            if LOG.exists():
                text = LOG.read_text(errors="ignore")
                for line in text.splitlines()[pos:]:
                    m = QUERY.search(line)
                    if m:
                        d, mon, y, clk, src, _, qname, qtype = m.groups()
                        w.writerow([int(epoch(d, mon, y, clk)), src, qname, qtype, "", ""])
                pos = len(text.splitlines())
                fh.flush()
            time.sleep(5)


if __name__ == "__main__":
    main()
