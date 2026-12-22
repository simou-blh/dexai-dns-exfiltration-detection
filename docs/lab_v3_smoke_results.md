# Lab v2 (parallel, v3 scripts) — pre-run smoke test and tool measurability

Pre-registered by `docs/blind_test_protocol_v14.md` (rules 3–4) and the 2026-12-22 amendment. v14 is FROZEN;
the lab only generates traffic. This note records the smoke test run **before** the scored run, on **throwaway
domains and seeds** (disjoint from the committed `rNN.test` / `bN.test` schedule). All smoke data was discarded
with `docker compose down -v`; **no detector was run on it**. The committed schedule
(`lab/infected/schedule_v3.yml`) is unchanged.

## Network isolation (verified before any traffic)
`labnet` is `internal: true` with no published ports. From inside a container: external DNS does not resolve
and an external ping fails (no egress). Build-time internet is used only to clone the pinned tools.

## Smoke result — every measured tool and every word mode produced the expected query count

Throwaway run, characteristic per-mode gaps, short durations. Counts are from the resolver query log
(real tools) and the client manifest (emulated senders).

| Tool / mode | qtype | expected shape | smoke count | status |
|---|---|---|---|---|
| iodine (fast) | NULL | sustained tunnel after `Version ok` handshake | 34 in 30 s | **measured** — tunnel established via the resolver |
| dnscat2 (fast) | TXT/CNAME/MX | session established, then beacon | 31 in 30 s | **measured** — `Session … UNENCRYPTED` established via the resolver |
| dnsshell (fast) | A | ~duration/gap | 20 | **measured** (emulated client leg) |
| words fast | TXT | ~duration/gap (gap 1.0) | 20 | **measured** |
| words burst | TXT | ~2×duration (gap 0.5) | 39 | **measured** |
| words repeat | TXT | ~duration/2 (gap 2.0) | 10 | **measured** |
| words per_min | TXT | ~duration/60 (gap 60) | 3 | **measured** (marginal by design — see protocol) |
| words A-only | A | same as fast | 20 | **measured** (reported separately, outside the rules) |

## NOT MEASURED (after two fixes each; reported as "not measured", never as a miss)

Per the protocol, a tool that stays broken after two fixes is marked NOT MEASURED before the run, and a run
that sends no traffic is NOT MEASURED, never a miss. In the scored run, `run_client.py` sends **no traffic**
for these tools (so their failure cannot pollute the capture); their schedule slots remain for the record.

- **dns2tcp** (runs on `r04/r05/r06.test`). Fixes tried: (1) removed `-F` (foreground mode busy-loops at
  100 % CPU on Debian bullseye) and added an echo backend; (2) client local-endpoint modes `-l -` / `-l PORT`
  / `-e <generator>` and a longer `-t`. The `dns2tcpd` server authenticates a client **directly**
  (`client auth OK`), but BIND will **not relay its challenge response when recursing** through the resolver,
  so the tunnel never establishes on the only path the collector/detector observes. NOT MEASURED.
- **ozymandns** (runs on `r10/r11/r12.test`). Fixes tried: (1) installed `libwww-perl` for `LWP::UserAgent`;
  (2) rewrote the pinned Perl to the current `MIME::Base32` 1.303 API (`encode_base32`/`decode_base32`,
  RFC 4648 — same alphabet) and corrected the `nomde.pl` / `geta.pl` invocation. The 2005 `nomde.pl` server
  still will not host a file under bullseye Perl (dies at `nomde.pl:341` though the `-f` file exists); the
  client alone only produces an unrepresentative retry storm. NOT MEASURED.

## What this leaves for the adoption rules
Rule 3 (≥ 80 % of held-out **word-TXT** runs MALICIOUS) is judged on the word-TXT runs, which all work.
Rule 4 (no lab MALICIOUS lost vs v3+v6) excludes NOT MEASURED runs on both sides. The measured tunnel tools
are iodine, dnscat2 and the dnsshell client leg, plus the 12 word-TXT runs and 4 word A-only runs.
