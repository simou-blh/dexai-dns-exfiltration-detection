# Central DNS server demo (closed lab)

> **Status: written, not yet run.** These files have never been built or started. No container has run,
> and there are no results from this lab. What DexGuardDz would find here, misses and false alarms included,
> is unknown until it is run.

A demonstration of DexGuardDz's central DNS server mode (docs/DEPLOYMENT.md). **It is a demo, not a
benchmark**: five scripted clients on one PC say whether the path works end to end, not how well DexGuardDz
detects on a real network.

## What runs

| Service | Address | Role |
|---|---|---|
| `dns` | 10.55.0.2 | BIND 9.18. It is authoritative for `.test`, has **no upstream** (`forwarders {};`) and writes its query log to a volume. |
| `copier` | no network | It copies the query log every 30 s to `lab/out/server/copie/queries.log`: the **copy** DexGuardDz reads. |
| `pc1` to `pc4` | 10.55.0.11 to .14 | Normal clients, each with its own `.test` sites. They make ordinary lookups and sometimes a burst of random-label probes (the normal traffic that looks most like a tunnel). |
| `pc5` | 10.55.0.15 | The attacking client. It browses like the others and, at `FAST_AT` seconds, sends a fast emulated theft: dense base32 names under `exfil.test`. From `SLOW_AT` it sends a slow one: a few new names per hour. The data is `os.urandom` bytes. The ground truth is in `lab/out/server/attacker.jsonl`. |

- **The lab is closed.** The only network is `internal: true`. No service publishes a port, and the
  copier has no network at all. Only `.test` names are used.
- **The theft is emulated.** No real tunnel tool runs here. `pc5` reproduces on the wire the shape of a
  tunnel's queries.

## Running it (only when you choose to)

```
docker compose -f lab/docker-compose.server.yml build
set RUN_SECONDS=4500 & docker compose -f lab/docker-compose.server.yml up -d
python -m src.live.server lab/out/server/copie/queries.log --label dns-lab --kind bind --tz UTC --live-root <throw-away folder> --every 30
streamlit run dashboard/app.py -- --live-root <throw-away folder>
docker compose -f lab/docker-compose.server.yml down -v
```

`docker compose ... build` pulls `internetsystemsconsortium/bind9:9.18` and `debian:12-slim`, and installs
`dnsutils` and `python3`. This is the only time Internet access is used; the lab itself has no route out.

**Each PC learns for 24 hours.** During that time only Rapide decides. A short run (`RUN_SECONDS=4500`)
therefore shows the learning state and Rapide only. To see Patient and the full DexGuardDz, the lab
must run more than 25 hours (`RUN_SECONDS=93600`).
