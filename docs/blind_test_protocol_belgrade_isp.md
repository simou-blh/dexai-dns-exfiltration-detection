# Blind-test protocol — Belgrade ISP dataset

**Status: written and committed BEFORE any scoring of this dataset.** It fixes the detector,
the data handling, the units, and the targets in advance. The detector is the frozen final
system v3+v6; nothing is trained, tuned, re-selected, or threshold-changed on this data.

> **Renamed after scoring.** This dataset and its files were renamed to "Belgrade ISP dataset"
> (folder `belgrade_isp`, tables `blind_belgrade_isp_*`) after the one-time scoring. No result,
> threshold or number changed; only names changed.

## 1. Dataset and citation

- **DNS Exfiltration Dataset, University of Belgrade, Mendeley Data V3, 2023,
  doi:10.17632/c4n7fckkz3.3, CC BY 4.0.**
- Companion paper: doi:10.1007/s10207-023-00723-w.
- **Not redistributed.** Raw files live in `data/raw/belgrade_isp/` (git-ignored). Only count/rate
  tables are committed. SHA-256 verified on download: `dataset.csv`
  `f1bacba18d109f9f7017f08b7e14a8cf591c9d57b8c4ba79f50f3c657403cdec`, `dataset_modified.csv`
  `1d10d1c0b66cd9178781de0de65c8f36684aaac6db44fdaaaabb3c7bbf3cc9a8`.

## 2. Detector (frozen)

- The final system **v3 and v6**, one alert from either is enough. Reproduced from their
  frozen references (`FinalV3` over the 5 seeds against `v3_final_reference.csv`; `FinalV6`
  against `v6_final_reference.json`) through `src.live.engine`. The run stops if any frozen
  reference fails to reproduce.
- **No training, no re-selection, no parameter or threshold change on this data.** v3's
  models and percentile calibrators are frozen. v6's rule (`m`, `k`, `n`, stat) and whitelist
  are frozen.
- **v6 calibration is part of the frozen algorithm, not a tuning.** v6 sets its count limit at
  its frozen percentile of *this network's own first-half (baseline) hours*, then judges only
  the later (scored) hours. This per-network baseline is how v6 is defined and how it ran in
  every earlier test; the percentile and rule are not changed here. The limit is computed once
  over the whole benign network and applied to every source (it is a network-wide percentile,
  not a per-source threshold).

## 3. Data handling (fixed now)

- **Query name** = the `request` column (the full FQDN, e.g. `carweb.dnsresearch.ml`).
- **Registered domain** = the `domain` column (already the registrable domain, e.g.
  `dnsresearch.ml`), used for the `(source, domain)` grouping.
- **Source key** = the `user_ip` column (anonymised). It only groups queries; it is **never a
  feature** and is never shown to the detector.
- **Timestamps.** `dataset.csv` timestamps are integer **milliseconds** → divided by 1000 to
  seconds. `dataset_modified.csv` timestamps are integer **seconds** → used as is. Resolution
  is coarse (many queries share one instant); rows are ordered by timestamp with a stable sort,
  which leaves the 60-second windows and the hour buckets unchanged.
- The 22 feature columns of the dataset are **ignored**; v3+v6 recompute their own features
  from the name, timestamp and source only.

## 4. Time split

- `dataset.csv` spans **28 recorded hours** (≈26.3 h wall-clock, 2021-06-23/24). **Baseline =
  first 14 hours** (v6's own first-half rule, capped at 24). **Scored = the remaining 14
  hours.** v6 judges only the scored hours. v3 (60-second windows) needs no baseline; the
  combined v3+v6 false-positive figure is reported over the **scored hours** so the two layers
  cover the same period, with the all-hours v3 figure given as a secondary number.

## 5. Which sources have enough history for v6

- Of **35,989** distinct clients, **21,963** have at least one baseline hour and at least one
  scored hour, so v6 can judge them. The rest appear only in the baseline or only in the
  scored half and get no v6 decision (v3 can still flag any 60-second window with ≥5 queries).
- Clients by recorded hours: ≥2 h 31,201; ≥6 h 19,942; ≥13 h 9,961; ≥24 h 3,800.

## 6. Units and metrics (targets fixed now)

Scored **once**. Benign false positives and tunnel recall are measured separately, as in the
project's other blind tests: benign traffic is scored on its own (every alert is a false
positive), and the attack traffic is scored on its own for recall.

**(a) Benign false positives — target: alert (MALICIOUS) rate < 1% per unit.**
Benign rows only (the 3 attack domains' attack rows removed). Reported for the scored hours:
- v6 unit = `(source, registered domain, hour)`: % MALICIOUS (alert) and % REVIEW.
- v3 unit = 60-second window with ≥5 queries: % MALICIOUS and % REVIEW.
- combined v3+v6 per client: share of benign clients with ≥1 alert, and **REVIEW per client
  per day**.

**(b) Tunnel detection (recall) — reported per tool, no pass/fail threshold.**
Attack rows only, grouped by their real source, judged with the benign-derived v6 limit.
There is **no tool column**, so detection is reported **per attack domain** (the tool proxy):
- `dnsresearch.ml` — 2 clients, the lab DNSExfiltrator domain (same domain as the modified
  file); `e5.sk` — 140 clients; `mcafee.com` — 91 clients. The dataset documents the tools as
  **iodine** and **DNSExfiltrator**; the domain→tool mapping is stated as inferred, not
  asserted.
- For each: % of `(source, domain, hour)` units that are **MALICIOUS**, and % that are
  **MALICIOUS or REVIEW**; the same at the 60-second-window level.

**(c) `dataset_modified.csv` — attack only, recall only.** 42,301 rows, all attack, one domain
(`dnsresearch.ml`), 2 clients, a single ≈5.4-hour session. No benign traffic, so no
false-positive rate and no real leak test here. v3 needs no baseline; v6 is run with the
`dataset.csv` benign-derived limit, flagged as a caveat (different session, no own baseline).

## 7. Leak check (pre-registered result)

The label must not be recoverable from identity alone:
- **By `user_ip`: not recoverable.** 210 of the 212 attack clients also send benign traffic
  (only 2 are attack-only), so the source IP does not separate the classes.
- **By `domain`: partially recoverable** — all attack is in 3 domains and `dnsresearch.ml` is
  attack-only. **But v3+v6 never use the domain (or the IP, or any resolver field) as a
  feature**; they judge name shape and per-`(source, domain)` volume only, so they cannot
  exploit this association. This is recorded so the reader knows a naïve domain classifier
  would leak, and that the frozen detector does not.

## 8. Outputs

Count/rate tables only, under `results/tables/`: `blind_belgrade_isp_benign.csv`,
`blind_belgrade_isp_tools.csv`, `blind_belgrade_isp_review.csv`, `blind_belgrade_isp_modified.csv`, and a short
`blind_belgrade_isp_summary.csv`. **No raw data, no name, no address is committed.** The test is run
once; the scoring code is `src.experiments.blind_belgrade_isp` (new, non-frozen), run under
`python -I`.
