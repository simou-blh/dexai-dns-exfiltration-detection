# v14 development pass conditions (pre-registered)

Committed **before any v14 code is written or any candidate fix is tried.**

Date: 2026-12-22.

## Status of the "last attempt" declaration

v13 was declared the **last attempt** (`docs/v13_dev_pass_conditions.md`). It was then given a
conditional-adoption protocol (`docs/blind_test_protocol_v13_extension.md`) and scored once on two new
benign CTU-SME-11 devices. **v13 failed adoption rule 2** — on Windows7full-2 it produced **9 REVIEW on
one source-day** (limit < 5) — while meeting rule 1 (0% MALICIOUS). v13 and its result stand, unchanged
and reported (`docs/results_chapter.md` §9.1, `results/tables/v13_adopt_*.csv`, `ctu_v2_*`).

**v14 is a further attempt made after that declaration**, at the explicit direction of the project owner,
and is **development-only until frozen**. If v14 does not pass the conditions below, v3+v6 remains the
final system and v14 is reported as a failure, exactly like v12 and v13's development failures.

## What v14 may change — exactly one thing

v14 is **frozen v13 with one change: the condition under which the query-type layer may raise REVIEW.**
Everything else is byte-for-byte v13 and may not change: v3, v6, the raw-name scope filter, the v6 plain
uniqueness floor (0.45), the query-type model weights, and the query-type **MALICIOUS** threshold
(`alert = 0.429322487`). The MALICIOUS decision of v14 is therefore **identical to v13** on every unit;
only some units v13 calls REVIEW may become BENIGN. **No domain allowlist and no device allowlist** is
permitted.

## Diagnosis that motivates v14 (already-scored dev data)

On Windows7full-2 the 9 REVIEW units that broke v13's rule 2 all come from the **query-type layer**
(v3 and v6 both silent; `results/tables/ctu_v2_v13_review_origin.csv`). All 9 are a single real-DNS
domain, scored **best = 0.3809** — inside the REVIEW band (doubt `0.349786` ≤ best < alert `0.429323`) —
and each reaches the doubt score in **only one** 10-minute window, with ~8 queries and a non-plain count
of 5–6 (at the `c_min = 5` gate). v3+v6 call them BENIGN: v3's name model is silent and v6 sees a
repeated, known domain (not rare names), below its burst limits.

By contrast, of **1,181** dev + lab tunnel units that reach the doubt score, **0 sit in the REVIEW band**:
every tunnel unit that reaches doubt also reaches the MALICIOUS alert score (best 0.51–1.0, windows of
thousands of queries). **The query-type REVIEW band contains benign single-window noise and no tunnels.**
(`results/tables/ctu_v2_qtype_review_diag.csv`, `ctu_v2_qtype_tunnel_band.csv`.)

## Candidate rules — at most three, fixed here in advance

Each candidate changes only when a unit's query-type column may be set to WEAK (REVIEW). The ALERT
(MALICIOUS) path, the model weights, `s_min` and `c_min = 5` for the ALERT path, v3, v6, scope and the
uniqueness floor are untouched. Parameters are chosen to be independent of any one device, not tuned to
the observed benign score.

- **(a) Higher REVIEW threshold.** Raise the REVIEW cutoff to the midpoint of the frozen doubt and alert
  thresholds: `doubt' = (0.349786 + 0.429323) / 2 = 0.389554`. A unit is REVIEW only if its best gated
  window score is in `[doubt', alert)`. (Halves the REVIEW band; not tied to any device's value.)
- **(b) Minimum query count for REVIEW.** A 10-minute window may contribute to the REVIEW decision only
  if its non-plain query count is at least **twice** the ALERT gate: `>= 2 * c_min = 10`. The ALERT path
  keeps `c_min = 5`. (REVIEW requires a larger non-plain window than a bare alert.)
- **(c) Repeated doubt (within-unit persistence).** A unit is REVIEW only if **at least two** of its
  10-minute windows reach the doubt score. (Mirrors v6's persistence idea; a single stray window never
  raises REVIEW.)

## Development pass conditions — all required

Checked on development data only (the four CTU devices, the dev tunnels, and lab test 1). No blind data
and no Windows7full-3 are touched here.

- **D1 — REVIEW safety margin.** The maximum REVIEW count on the worst (source, day) is **≤ 3** on **all
  four** CTU devices: Windows7AD, iPhone-Xs, Windows7full-2, Nokia-TA1043-1. (Stricter than the adoption
  limit of < 5, as a margin.)
- **D2 — MALICIOUS false alarms < 1% on each CTU device.** For the two devices v13 was fitted on
  (Windows7AD, iPhone-Xs) the rate is computed on the **held-out days only** (2023-02-24…26). For
  Windows7full-2 and Nokia-TA1043-1 (now development data) all days are used. (v14's MALICIOUS set equals
  v13's, so this re-confirms v13's MALICIOUS behaviour on the held-out split.)
- **D3 — No MALICIOUS detection lost against v13.** For every unit v13 calls MALICIOUS on lab test 1 or
  the dev tunnels, v14 must also call it MALICIOUS. (Holds by construction, since v14 changes only the
  query-type WEAK path; verified and reported, not assumed.)
- **D4 — Cost disclosed.** Every tunnel unit that drops from REVIEW (under v13) to BENIGN (under v14) is
  reported, per candidate.

Carried-over disclosed limitations, unchanged: the **GraphTunnel REVIEW load** (≈236 per source-day, from
the frozen v3/v6 layers v14 may not change) and the **untestable CIC gate** (that network was never
processed).

## Selection and tie-break — fixed here in advance

If several candidates pass every condition, keep the one that **loses the fewest tunnel REVIEW units**
(D4). If they tie on that count, prefer in this fixed order: **(c)** repeated doubt (not numerically
tuned), then **(a)** higher threshold, then **(b)** count gate. If **no** candidate passes, **stop and
report**; v3+v6 stays final. **No fourth candidate** is added.

## If one passes

v14 is frozen (its query-type REVIEW rule, and the hashes of the frozen v3/v6/v11/v12/v13 files it depends
on, are recorded), and `docs/blind_test_protocol_v14.md` is committed: the **same four adoption rules as
v13**, with **Windows7full-3** as the new benign device (rules 1 and 2, REVIEW limit < 5 unchanged), then
the corrected lab v2 (rules 3 and 4). Results will report all judgeable units and real-DNS units
separately, and v3+v6 and v13 beside v14 for information. Windows7full-3 shares the CTU-SME-11 network and
the calibration dates, so it is a near domain, not independent; and where in-scope units are few, a pass
is weak evidence. Scoring happens only after that protocol is committed and the Windows7full-3 archive's
MD5 is verified against Zenodo without reading its contents.

## Outcome (2026-12-22)

Evaluated with `src/experiments/score_v14_dev.py` (`FinalV14`, rules a/b/c), scoring frozen v13 and
each candidate once on the four CTU devices, the dev tunnels and lab test 1. Tables:
`results/tables/v14_dev_review.csv`, `v14_dev_fp.csv`, `v14_dev_tunnel_cost.csv`,
`v14_w7ad_review_origin.csv`.

All three candidates do exactly what the diagnosis predicted:
- **D4 / tunnel cost — all three lose 0 tunnel REVIEW units** (the REVIEW band holds no tunnels).
- **D3 — 0 MALICIOUS lost vs v13** on every device, the dev tunnels and lab test 1 (by construction).
- **D2 — MALICIOUS FP < 1% on each device** (identical to v13): Windows7AD **0.838% on held-out days
  (14/1,670)**, iPhone-Xs 0% (0/386), Windows7full-2 0% (0/423), Nokia 0% (0/333). (See the correction
  note below: the first run of the harness reported Windows7AD held-out as 0.345% using a wrong day mask;
  the correct, protocol-defined figure is 0.838%, which still passes D2.)
- Each **reduces Windows7full-2 REVIEW from 9 to 3** per source-day.

**But all three FAIL D1**, and not on Windows7full-2 — on **Windows7AD, which stays at 7 REVIEW per
source-day** under every candidate, unchanged from v13. The reason is structural: of Windows7AD's 22
benign REVIEW units, **21 are v6-WEAK and only 1 is query-type** (`v14_w7ad_review_origin.csv`). v14's
one permitted change touches only the query-type REVIEW path, so it cannot move a v6-driven REVIEW load.

**No candidate passes. v14 is not frozen; v3+v6 stays the final system. No fourth candidate is added,**
as pre-registered. `docs/blind_test_protocol_v14.md` is not written and no blind data or Windows7full-3
is touched.

**Note on the D1 definition (flagged for the owner).** D1 was pre-registered over the *whole* device
stream (the held-out qualifier was attached only to D2, the MALICIOUS-FP condition). Windows7AD's worst
source-day (7) falls on a calibration (early) day; on **held-out days only** Windows7AD's v13 REVIEW is
**3** per source-day (`results/tables/v13_review_per_src_day.csv`), which would pass D1. Under a reading
of D1 that uses held-out days for the two fitted devices, all three candidates would pass D1 and the
tie-break would select rule (c). This interpretation was **not** adopted here, because changing the gate
after seeing that it decides the outcome is exactly the move pre-registration exists to prevent. The
choice between the two readings is the owner's; it is recorded here rather than made unilaterally.

## Owner deviation (2026-12-22, dated note before freezing)

The owner reviewed the Outcome above and directed: **do not re-read D1.** D1 is recorded as **FAILED as
committed** — Windows7AD's worst source-day is **7**, above the D1 limit of 3. The decision to continue
to a freeze was made **after** seeing this result and is a **disclosed, owner-approved deviation, not a
pass.** Note that **7 is also above the adoption REVIEW limit of 5**, so it is a real warning sign carried
forward, not a formality: v14 ships with a Windows7AD REVIEW load that exceeds even the adoption limit on
calibration days (held-out days give 3).

**Which layer causes the 7** (`results/tables/v14_w7ad_worst_group.csv`): the worst source-day group of 7
is **entirely v6-WEAK (7 of 7; 0 v3, 0 query-type)** for v13 **and for every candidate a/b/c** — the v6
load is identical across them because v14 changes only the query-type REVIEW path. The query-type change
cannot reduce it.

**Selection by the committed tie-break only, nothing else changed.** All three candidates are equal on
D2 (MALICIOUS FP), D3 (0 MALICIOUS lost) and D4 (0 tunnel REVIEW lost), so they tie on tunnel-REVIEW loss
(0 each); the pre-registered order (c, then a, then b) selects **rule (c): a unit may be query-type
REVIEW only if at least two of its 10-minute windows reach the doubt score.** v14 is frozen with rule (c);
no parameter is retuned.

## Correction note (2026-12-22): Windows7AD held-out D2 denominator

The first harness run reported Windows7AD held-out MALICIOUS FP as **0.345% (24/6,953)**. That used a
**wrong held-out day mask**: `score_v14_dev.py` built the mask from the parquet's `day` column (the
capture-local date) via a per-unit modal merge, instead of `unit_day` (the UTC date from
`hour*3600 + t0`) restricted to **CTU_LATE = {2023-02-24, 25, 26}** — the definition the protocol states
and the committed `src/experiments/score_v13.py` uses. The two disagree because the parquet date is offset
by about a day at the boundary (the parquet shows 02-20 rows that `unit_day` maps to 02-21), so the mask
pulled in the wrong set of units and inflated both numerator and denominator.

Re-scored with the protocol definition, **v13 and every v14 candidate give Windows7AD held-out =
14 / 1,670 = 0.838%**, which **reproduces v13's committed result (316f2e3, `results/tables/v13_ctu_fp.csv`)
byte-for-byte**. So this is a harness denominator/day-set bug, **not** a detector or pipeline difference —
the detector is identical. The harness mask has been fixed to `unit_day`+`CTU_LATE`, and
`results/tables/v14_dev_fp.csv` now carries the corrected figures (Windows7AD 14/1,670; iPhone-Xs 0/386).
D2 still **passes** (0.838% < 1%) and no dev-pass conclusion changes: D1 still fails at 7 on Windows7AD,
v14 stays frozen only under the owner-approved deviation.

| detector | span | benign units | MALICIOUS | rate |
|---|---|---|---|---|
| v13 (committed 316f2e3) | heldout(late) CTU_LATE | 1,670 | 14 | 0.838% |
| v13 (re-scored now) | heldout(late) CTU_LATE | 1,670 | 14 | 0.838% |
| v14-c (re-scored now) | heldout(late) CTU_LATE | 1,670 | 14 | 0.838% |
| v14 harness (first run, buggy mask) | parquet-`day` ~early | 6,953 | 24 | 0.345% |
