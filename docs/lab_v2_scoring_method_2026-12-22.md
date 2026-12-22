# Lab v2 scoring method — dated note (2026-12-22)

Committed **before any v3+v6 / v13 / v14 decision on the lab v2 capture** is seen, per the owner's
instruction of 2026-12-22. It fixes the input/unit method for adoption rules 3 and 4
(`docs/blind_test_protocol_v14.md` §4) and records the one deviation and its limit. The detector is
frozen (`src/v14/check.py` verified: rule=c, persist=2, wrapping v13 reference `eb0117e59a24…`,
joblib `49f4e17586bf…`). Nothing here changes a detector, a threshold, or a model variant.

## 1. Primary method, and why — with the protocol quoted

**Primary analysis (the only one that decides adoption): per-run, self-baseline — the committed v1
lab method.** Each lab run is scored as its own event stream (only that run's queries, isolated by its
own registered domain), with the run's own hours as the v6 baseline, exactly as
`src/experiments/score_v13.py::lab()` and the lab path of `src/experiments/score_v14_dev.py` do. The
only change from those is that **every** run is scored (they scored even runs only, a v13-dev
leave-one-out split); here v13/v14 are frozen, so there is no train/test split and **every run is
held out** (`docs/blind_test_protocol_v13_extension.md` §4).

Why this method, chosen before any v2 decision was seen:

- It is the method the **committed v13/v14 lab decisions already use** (`results/tables/v13_lab_detection.csv`
  and the lab contribution to `results/tables/v14_dev_tunnel_cost.csv`). Using it keeps the v2 result
  comparable to what is already on record, and the harness is validated by reproducing those committed
  decisions exactly before any v2 scoring (point 4 of the owner's instruction).

- **What `docs/blind_test_protocol_v14.md` says about lab input.** The protocol judges the lab
  **per run**, and defers the lab v2 construction to the extension's A2–A4. It does not prescribe a
  single-stream sensor input for the lab. Verbatim:

  > 3. **≥ 80% of the held-out dictionary-word TXT tunnel runs are MALICIOUS** — the **corrected lab v2**
  >    (`docs/blind_test_protocol_v13_extension.md`, amendment A2–A4 … 12 runs = fast/burst/per_min/repeat × 3 …)
  > 4. **No lab run that v3+v6 flags MALICIOUS is lost by v14** (same corrected lab v2). …

  The protocol's only "whole stream" language is about the **CTU benign device** for rules 1 and 2,
  not the lab:

  > Rules 1 and 2 are judged on the **whole stream** of the new benign device — no held-out exception
  > and no reinterpretation afterwards. Rules 3 and 4 use the corrected lab v2 …

  So the protocol does **not** explicitly require a different lab method. The per-run method is
  consistent with it; there is no contradiction that forces a stop.

## 2. The limit of the primary method (recorded honestly)

Each run is judged **without any other traffic around it**. There is no concurrent benign load, no
unrelated domains in the same window, and v6 calibrates its rare-name limit from the run's own early
units. This is an **easier setting than a real network**, where a detector must separate a tunnel from
simultaneous benign traffic and a baseline learned from clean history. A pass under this method is
therefore **not** evidence of real-network performance; it is the same (favourable) lab setting under
which v3+v6 and v13 were already measured, kept identical so the v14 comparison is fair.

## 3. Secondary analysis (fixed now, does not decide adoption)

A **secondary** analysis is computed in the same scoring session and reported **beside** the primary
for every run, whatever it shows: **full capture as one time-ordered stream, every unit scored, no
warmup mask** (v6 still learns its reference level from the detector's baseline hours, but no unit is
excluded for being in them, mirroring the committed lab scorer's no-scored-mask behaviour). Decisions
are attributed to a run by its **registered domain**.

- The same input feeds **v3+v6, v13 and v14** in both analyses.
- This does **not** decide adoption. It exists because the owner's original point 2 (realistic
  single-sensor stream) is withdrawn only as the *primary*; the secondary preserves that view.
- **Any run whose decision changes between the primary and the secondary is listed explicitly** in the
  results, and later in the dossier.
- Known artefact, recorded in advance: under the frozen detector's warmup (`baseline_hours` = first
  half of recorded hours), this ~2 h capture makes **hour 0** the warmup. The v14-frozen schedule packs
  the longest per_min runs first, so **runs 22, 23, 24 (words/per_min/TXT — 3 of the 12 rule-3 runs),
  and runs 3, 9, 15 (per_min, non-rule-3)** fall entirely in hour 0. The secondary scores them anyway
  (no mask); the primary is unaffected (each run self-baselines).

## 4. Model variant (point 3)

`which=tool` selects the frozen query-type model variant **trained without that tool**
(`src/v13/final.py::fit` fits one leave-one-tool-out model per tool; `FinalV13.levels(..., which=t)`
and `FinalV14.levels(..., which=t)` load `models[t]`). So each run is judged by the variant that
**never saw its tool in training** — word runs by the **words-held-out** variant (`which="words"`).
This is stated again in the results.

## 5. Decisions reported, per run

For every run: tool, mode, qtype, emulated-vs-real, query count, and the **v3+v6**, **v13** and **v14**
decision (MALICIOUS / REVIEW / BENIGN) with the **layer** behind each (v3, v6, or query-type), under
both the primary and the secondary input. A run that reaches only REVIEW is **not detected**
(detection = MALICIOUS). The 6 NOT-MEASURED runs (r04–r06 dns2tcp, r10–r12 ozymandns) sent no traffic
and are excluded from both rules, on both sides.

## 6. Capture under test (sha256)

`lab/out/collector.csv` `9d1a3ff335a0ebaf9bca805252cb5a53f1a68a580b9b8e59ad286eee78964681`;
`lab/out/manifest.jsonl` `b607d5bae1d5bbb3baa5b93fe4f65559c5d8c532efd3b0faefa75da36e1be27b`.
Per-run query counts: `results/tables/lab_v2_query_counts.csv`.

## 7. Addendum (2026-12-22) — RAM minimum and write order

RAM free-at-start minimum lowered from 6 GB to **5 GB** by the owner: the 6 GB figure was an
operational safety margin, not a scientific condition, the identical scoring path had just completed
on the v1 lab data on this machine, and this capture is small. The two analyses are computed one after
the other and each analysis's tables are written to disk as soon as that analysis completes (primary
first, then secondary), run with `LOKY_MAX_CPU_COUNT=4`.

## 8. Deviation (2026-12-22) — benign used one registered domain per client, not many

The corrected-lab plan (`docs/blind_test_protocol_v13_extension.md` §4.2) required the benign client to
query **a larger set of registered domains**, so the benign side is not a single domain. The committed
`lab/infected/schedule_v3.yml` instead gave each benign client four names that are all **sub-domains of
one registered domain** — benign1 `shop/news/cdn/mail.b1.test` (all `b1.test`), benign2
`portal/media/api/docs.b2.test` (all `b2.test`). Because every detector keys its units by
**(src, registered domain, hour)**, each benign client collapses to a **single registered domain**, i.e.
exactly the single-domain benign the plan meant to avoid. This is a generation-time error in the benign
domain pool (sub-domains written where distinct registered domains `b1.test, b2.test, b3.test …` were
intended), recorded here as a disclosed deviation. The lab was already frozen and scored once, so it is
not regenerated; the benign result is therefore **weak evidence only**, as the schedule's own note says.

Consequence seen in scoring: both benign clients are called **MALICIOUS (3/3 units)** by **v3+v6, v13 and
v14 alike** — the random-label probe bursts under one registered domain look to v6 like a rare-name
tunnel. This is **not** a v14 regression: the current final system **v3+v6 raises the identical 3/3**
false alarms (`results/tables/v14_lab_v2_benign.csv`). The real false-alarm test is rule 1 on the
Windows7full-3 device (v14 = 0.0%), not this scripted lab benign.
