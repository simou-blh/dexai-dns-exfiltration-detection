# Lab v2 scored-run query counts (corrected parallel lab)

Pre-scoring record, committed **before** any v3/v6/v14 scoring of this capture
(blind-test discipline per `docs/blind_test_protocol_v14.md`). Counts only —
no domain contents, no addresses.

Scored run: 2026-12-22, 19:49:41 → 21:56:52 local; 31 runs, 4 infected clients,
2 benign clients, closed internal `labnet` (no egress). Per-run counts in
`lab_v2_query_counts.csv`.

## Capture file hashes (sha256)

| File | sha256 |
|---|---|
| `lab/out/collector.csv`  | `9d1a3ff335a0ebaf9bca805252cb5a53f1a68a580b9b8e59ad286eee78964681` |
| `lab/out/manifest.jsonl` | `b607d5bae1d5bbb3baa5b93fe4f65559c5d8c532efd3b0faefa75da36e1be27b` |

Real-tool counts (iodine runs 1–3, dnscat2 runs 7–9) are from the resolver query
log, per registered domain; all other counts are from the manifest `run_end` records.

## Composition

- **31 runs** total.
- **6 runs NOT MEASURED** (sent no traffic; excluded from the rules on both sides):
  dns2tcp `r04/r05/r06.test` (runs 4,5,6) and ozymandns `r10/r11/r12.test`
  (runs 10,11,12). Reasons in `docs/lab_v3_smoke_results.md`.
- **12 word-TXT runs** (runs 16–27) — the rule-3 population.
- **4 word A-only runs** (runs 28–31) — reported separately, outside the rules.
- Measured real tunnels: iodine (1–3), dnscat2 (7–9); emulated dnsshell leg (13–15).
