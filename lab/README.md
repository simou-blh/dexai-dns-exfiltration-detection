# DEXAI closed DNS-tunnel testbed

A small, **air-gapped** Docker lab that makes the kinds of DNS-tunnel traffic the recorded datasets do
not contain — slow tunnels, 5-to-10 minute bursts, repeated-name tunnels — plus a benign client with a
wildcard-style probe. It exists only to test the DEXAI detectors. It is prepared here; **nothing runs
until you choose to run it.** See the rules it must obey in `docs/blind_test_protocol_v11.md`.

## It is closed by design
- One Docker network, `labnet`, with `internal: true`. There is **no route to the host or the Internet**,
  and **no service publishes a port**. The test to prove this is `tests/test_lab.py`.
- The only zone is `lab.test`, a name reserved for testing that never resolves on the real Internet.
- Every byte a tunnel "exfiltrates" is random data made inside the lab from `/dev/urandom` and thrown
  away. No real file, account, credential or address is ever used or sent anywhere.
- The collector logs **time, source container, query name, query type, response code and response size**
  — never payload or answer content.

## Containers
| Service | Address | What it does |
|---|---|---|
| `resolver` | 10.53.0.2 | bind9, authoritative for `lab.test`, recursive for the lab only; writes the query log the collector reads |
| `c2` | 10.53.0.3 | the **server** side of the tunnel tools, each on its delegated subzone (`io`, `dt`, `d2`, `oz`, `sh`) |
| `infected` | 10.53.0.11 | the **client** side; runs `infected/schedule.yml` and writes `manifest.jsonl` |
| `benign` | 10.53.0.12 | ordinary lookups and a random-label wildcard probe |
| `collector` | 10.53.0.4 | turns the query log into `out/collector.csv`, fields above only |

## Installing the tools (you do this, once, before building)
Debian packages `iodine` and `dns2tcp` are installed by the Dockerfiles. `dnscat2`, `ozymandns` and
`dnsshell` are not packaged: clone them into `c2/opt-tools/` and `infected/opt-tools/` at a commit you
record, and uncomment their lines in `c2/servers.sh` and the client map in `infected/run_client.py`.
Until you do, those runs are written to the manifest as "not present" and skipped — never faked.

## Running it (only when you want to)
```
# Windows
powershell -File scripts\lab.ps1 build
powershell -File scripts\lab.ps1 up -RunSeconds 86400     # runs, then stops and copies logs
powershell -File scripts\lab.ps1 score
# Linux/macOS
scripts/lab.sh build && scripts/lab.sh up 86400 && scripts/lab.sh score
```
`up` copies `out/collector.csv` and `out/manifest.jsonl` to `data/raw/lab/` (git-ignored). `score`:
1. `src.data.build_lab_events` turns the log into `data/raw/lab/lab_events.parquet` and counts into
   `results/tables/lab_counts.csv`;
2. `src.experiments.score_lab` measures false positives on the benign client and the wildcard probe, and
   detection per tunnel run, with the **frozen** detector (v3 + v6 today; v11 when it is built and frozen).
   It writes counts only and refuses to run twice.

## Honesty
The benign traffic here is generated, so a low false-positive rate on it is **weak evidence** and is
reported as such. The real false-positive evidence is the owner's own-traffic capture. The attack
traffic is synthetic and comes from one closed PC; it shows whether a detector *can* catch these shapes,
not how often real attackers use them.
