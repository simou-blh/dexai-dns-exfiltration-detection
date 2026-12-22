# Blind-test / conditional-adoption protocol for v14

Committed **before any blind scoring of v14.** Pre-registration discipline: v14 is frozen, the target is
written here, and the result is reported whatever it is.

Date: 2026-12-22.

## 1. Deviation on record — v14 was frozen after D1 FAILED (read this first)

v14's development-pass conditions (`docs/v14_dev_pass_conditions.md`) were **not all met.** Condition
**D1 (max REVIEW per source-day ≤ 3 on all four CTU devices) FAILED as committed**: on **Windows7AD the
worst source-day is 7**, above the D1 limit of 3 — and also above the **adoption REVIEW limit of 5** used
below. This is a real warning sign, carried forward, not a formality. (On held-out days only, Windows7AD's
REVIEW is 3; D1 was pre-registered over the whole stream, and that reading was not changed after the fact.)

The worst group of 7 is **entirely v6-WEAK** (7 of 7; 0 v3, 0 query-type), identical for v13 and every
candidate (`results/tables/v14_w7ad_worst_group.csv`). It comes from the **frozen v6 layer**, which v14 —
whose single permitted change is the query-type REVIEW gate — cannot touch.

The project owner reviewed this and **directed that v14 be frozen and tested anyway, as a disclosed,
owner-approved deviation — not as a pass.** The decision to continue was made **after** seeing the D1
failure. Everything else below (the four adoption rules, the limit of 5, the whole-stream basis) is
**unchanged from v13's protocol and is not reinterpreted**.

## 2. The frozen detector

v14 = **frozen v13 with exactly one change**: a unit's query-type column is REVIEW only if **at least two
of its 10-minute windows reach the doubt score** (rule c, selected by the committed tie-break among three
pre-registered candidates that tied at zero tunnel-REVIEW loss). v3, v6, the raw-name scope filter, the v6
plain uniqueness floor (0.45), the query-type model weights and the query-type **MALICIOUS** threshold
(`alert = 0.429322487`) are byte-for-byte v13. **v14's MALICIOUS decision is identical to v13 on every
unit**; only some units v13 calls REVIEW become BENIGN.

Freeze reference: `results/tables/v14_final_reference.json` (rule, inherited thresholds, and the hashes
below). Verified by `src/v14/check.py`.

| Wrapped v13 artifact | sha256 |
|---|---|
| `results/tables/v13_final_reference.json` | `eb0117e59a24ee8e6189648c9aae6c449bf1731f823a594821bb2e735501047b` |
| `data/processed/v13/final.joblib` (git-ignored) | `49f4e17586bfb57b8072ed4b779017b9c5dba4ec9eee050e1db35013bed093bd` |

Frozen code (git blob sha1): `src/v14/final.py` `d6611350938d6b3508eccfc3fa0a48e083948e8a`; v13 `final.py`
`916b4bed…`, `core.py` `5b14ac06…`; v3/v6/v11/v12 as recorded in the freeze reference. No part of this
changes during the test.

## 3. What is already decided before any scoring

- The detector is frozen (section 2). **No retraining, no threshold change**, for any result.
- **v3+v6 and v13 are reported beside v14 on every dataset and in every table**, for information.
- The new benign device below is **scored once**. The result is reported **whatever it is** — a failure
  is reported as a failure, exactly as v12, v13 and v14's development failures were.

## 4. Adoption rules — the same four as v13, unchanged

1. **MALICIOUS false alarms < 1%** on the new device.
2. **REVIEW < 5 per source per day** on the new device. **Limit < 5 unchanged.**
3. **≥ 80% of the held-out dictionary-word TXT tunnel runs are MALICIOUS** — the **corrected lab v2**
   (`docs/blind_test_protocol_v13_extension.md`, amendment A2–A4: each mode its own duration, each run its
   own registered domain and word list/seed, 12 runs = fast/burst/per_min/repeat × 3; the 1-query-per-
   10-minute word runs and the A-only tunnel are reported separately and do not count).
4. **No lab run that v3+v6 flags MALICIOUS is lost by v14** (same corrected lab v2). As with v13 this is a
   real, measured check, not true by construction.

Rules 1 and 2 are judged on the **whole stream** of the new benign device — **no held-out exception and no
reinterpretation afterwards.** Rules 3 and 4 use the corrected lab v2, which is **deferred** (lab v2 is not
yet built); until it is, rules 3–4 are untested and v14 cannot be adopted on rules 1–2 alone.

If all four pass: v14 is presented beside v3+v6 and v13, with the **Windows7AD v6 REVIEW load (7 per
source-day, above the limit of 5 on calibration days) disclosed** as a known limitation it does not fix.
If any fails: v14 is **not** adopted, not retuned; v3+v6 stays final; the result is reported.

## 5. Data — Windows7full-3 (the previously unopened reserve, scored once)

Location `data/raw/ctu_sme_11/` (git-ignored). Archive:

| Device | Archive file |
|---|---|
| Windows7full-3 | `CTU-SME-11_Experiment-VM-Microsoft-Windows7full-3_v1.0.0.tar.bz2` |

This device was **never opened** during v13 or v14 development. Processing is **identical to test 2 and
the v13 extension** (`src/data/build_ctu_sme11.py`): the `.tar.bz2` is **streamed**, only the Zeek
`dns.log.labeled` members are read, pcaps are never extracted; output is a git-ignored parquet; **only
counts and rates ever leave it.** The archive's **MD5 is verified against the value published on Zenodo**
(DOI 10.5281/zenodo.7958259) **before** any scoring; a mismatch stops the test. Verifying the MD5 hashes
the archive file only — it does **not** read or extract its contents.

**Windows7full-3 shares the CTU-SME-11 network and overlaps the v13/v14 calibration dates**, so it is a
**near** domain, not independent. As in the v13 extension, the labelling rule is the same (a unit counts
toward the false-alarm denominator only if every query in it is labelled Benign; mixed and unlabelled
units are excluded).

## 6. Reporting

For the new device, report:
- MALICIOUS false alarms over **all judgeable benign units** (rule 1) **and over in-scope units only**,
  with the unit count in each; where in-scope units are few, a pass is **weak evidence** and is stated so.
- The **real-DNS-only** false-alarm rate separately (as in §9.1 of the report), since most of this family's
  benign traffic is Windows name-service noise.
- REVIEW per source per day (rule 2), the layer behind every alarm, and the excluded units.
- **v3+v6 and v13 beside v14** for information.

## 7. Scoring order

1. Freeze committed (sections 2, `v14_final_reference.json`) and this protocol committed. ✔ (done when
   this file is committed)
2. **Verify the Windows7full-3 MD5 against Zenodo without reading the archive's contents.** Stop on a
   mismatch.
3. **Stop and show the owner the dev table and this protocol.** Scoring the device happens only on the
   owner's explicit go after that review, and only once.
