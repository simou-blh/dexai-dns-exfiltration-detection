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
