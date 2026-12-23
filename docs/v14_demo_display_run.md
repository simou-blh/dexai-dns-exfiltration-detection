# Frozen v14 on the demonstration recording: a display run

Written before the run (2026-12-23), so the conditions cannot move after the output is seen.

- **What it is.** One run of the frozen final detector v14 on the demonstration recording used by the
  dashboard (`src/experiments/attribution_demo.py`: the Tu et al. campus capture after the baseline,
  with the same six placed thefts, same seed, same hours). It is for **display only**: the dashboard's
  Accueil page will show the v14 verdict per PC instead of the v3+v6 decisions.
- **What it is not.** Not a benchmark, not a test, not a measure of accuracy. This recording is
  development data that v3 and v6 were built on.
- **The output is shown whatever it is.** No tuning, no threshold change, no second attempt with other
  settings, no change to the recording or to the placed thefts.
- **Déguisement cannot run.** The recording keeps the time, the client and the name only: it has no
  query type. The frozen v14 then decides with Rapide (v3) and Patient (v6) only, Déguisement set to
  "nothing" -- exactly the frozen path the live monitor already uses (`dashboard/verdict.score`). The
  query type is read only by the Déguisement layer; the scope filter and the Patient uniqueness floor
  read names, times and clients only, so v14 runs faithfully without it.
- **Files.** The v3+v6 file `results/tables/attribution_demo.json` is kept unchanged. The v14 output
  goes to a new file, `results/tables/attribution_demo_v14.json` (client labels, verdicts and counts;
  no real domain).

## Result (added after the run)

Run once with `python -m src.experiments.attribution_demo_v14`. A first launch stopped on a programming error in
the new script itself (a NumPy call), after scoring and before any verdict was written or shown; the line was
fixed and the script run again with the same settings. No setting was changed and no output was seen before.

Per client, in the same 28 hours after the baseline. *Before* is the v3+v6 file (`attribution_demo.json`, kept
unchanged): MALICIOUS when v3 or v6 said MALICIOUS. *After* is the frozen v14 (`attribution_demo_v14.json`),
Déguisement not run. Client labels only.

| Client | Theft added | Before (v3+v6) | After (v14) | Detector in v14 |
|---|---|---|---|---|
| client-029 | yes | MALICIOUS | MALICIOUS | Rapide (also 1 alert on another, non-theft domain) |
| client-013 | yes | MALICIOUS | MALICIOUS | Rapide |
| client-058 | yes | MALICIOUS | MALICIOUS | Rapide |
| client-011 | yes | MALICIOUS | MALICIOUS | Patient |
| client-019 | yes | MALICIOUS | MALICIOUS | Patient |
| client-020 | yes | not flagged (missed) | not flagged (missed) | -- |
| client-003 | no | MALICIOUS (false alarm) | MALICIOUS (false alarm) | Rapide |
| client-006 | no | MALICIOUS (false alarm) | MALICIOUS (false alarm) | Rapide |
| client-009 | no | MALICIOUS (false alarm) | MALICIOUS (false alarm) | Rapide |
| client-052 | no | MALICIOUS (false alarm) | MALICIOUS (false alarm) | Rapide |
| client-054 | no | MALICIOUS (false alarm) | MALICIOUS (false alarm) | Rapide |
| client-001 | no | REVIEW | REVIEW | -- |
| client-002 | no | REVIEW | REVIEW | -- |

- **Before v14:** 5 of the 6 placed thefts found; 5 clients with no theft flagged MALICIOUS (false alarms, all
  from Rapide on short bursts of unusual names); the slow `set_16, 1_per_min` theft on client-020 missed (v6 was
  known to miss it); client-029 also had one extra Rapide alert on a domain that is not the theft.
- **After v14:** the same at the level of the client. v14 loses none of the 5 found thefts, keeps all 5 false
  alarms and the extra alert on client-029, and still misses the client-020 theft. Its scope filter and Patient
  uniqueness floor change no client verdict here. (v14 counts hourly units: 41 MALICIOUS, 9 REVIEW.)
- The dashboard's Accueil page shows the v14 verdict per client and says, with counts read from the file, how many
  thefts were found and how many alerts are false.
