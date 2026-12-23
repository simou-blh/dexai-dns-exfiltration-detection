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
