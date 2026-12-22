# Pre-registered extension: a conditional adoption test for v13

Written and committed **before any scoring of the new data below, and before the lab v2 run.**
No detector is retrained and no threshold is changed. **v3+v6 stays the final system unless every
adoption rule in section 3 is met.**

Date: 2026-12-22.

## 0. Honest disclosure — why this test exists, and how it deviates

v13 was built as the **last attempt** (`docs/v13_dev_pass_conditions.md`) and it **failed its
pre-registered absolute development gates**: it does not meet the REVIEW limit on GraphTunnel
(held-out benign REVIEW load 236 per source-day), and the CIC gate **could not be tested** because
that development network was never processed into the raw-name dataset. Under the last-attempt rule
the correct outcome was reached and recorded: v13 was **not frozen**, and v3+v6 stayed final.

This document **deviates** from that rule. It re-opens v13 for a **conditional adoption test** on
new data. Two things must be stated plainly, because they are true:

1. **This breaks the "last attempt, no further attempt" commitment of the v13 pre-registration.**
   It is a deliberate, owner-authorised deviation, not an oversight.
2. **The adoption criteria in section 3 were chosen *after* v13's development results were seen.**
   They are therefore not a blind, before-the-fact target in the strict sense the project uses
   elsewhere; they are a post-hoc bar. This weakens the evidential value of a pass and is disclosed
   so a reader can weigh it.

To contain that weakness: v13 is **frozen now** (section 1) with recorded hashes; each dataset is
**scored once** and its result reported **whatever it is**; **v3+v6 is reported beside v13
everywhere**; and if v13 is adopted, the **GraphTunnel REVIEW limitation stays disclosed** in the
report, dossier and dashboard — adoption does not erase it.

## 1. Freeze of v13 (exactly as built in commit 316f2e3)

The v13 code is **byte-identical** to commit `316f2e3` (verified: `git hash-object` of the working
tree equals `git rev-parse 316f2e3:<path>` for every file below). The fitted artifacts are
git-ignored/uncommitted; the reference was **confirmed reproducible** by a deterministic re-fit from
the frozen code, which produced a **byte-identical** `v13_final_reference.json`
(`sha256 eb0117e5…`, VERDICT IDENTICAL). If at adoption time the reference cannot be reproduced to the
same sha256, scoring stops and the result is reported as not confirmable.

Frozen files and hashes:

| File | git blob (at 316f2e3 = working tree) |
|---|---|
| `src/v13/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` |
| `src/v13/core.py` | `5b14ac060b12b24e46b3dc66e5d22a3299af426f` |
| `src/v13/final.py` | `916b4bed52824c647223e414edc28fddee529b01` |
| `src/data/build_dev_names.py` | `bdb88aac505d24cd741db4028bda1f11711cbcb4` |
| `src/experiments/score_v13.py` | `8553c2bb51066fea429d253273c52c22af17f1ab` |
| `src/experiments/score_v13_devnets.py` | `35509858d47d9aac5db43261db25010b6d460089` |

| Fitted artifact | sha256 |
|---|---|
| `results/tables/v13_final_reference.json` (uncommitted; committed only on adoption) | `eb0117e59a24ee8e6189648c9aae6c449bf1731f823a594821bb2e735501047b` |
| `data/processed/v13/final.joblib` (git-ignored) | `49f4e17586bfb57b8072ed4b779017b9c5dba4ec9eee050e1db35013bed093bd` |

Reference summary (frozen): v6 plain uniqueness floor **0.45** (min over v6-alerting training tunnel
units 0.496); CTU fit days 2023-02-20…02-23; calibration benign = CTU-early (Windows7AD, iPhone-Xs),
dev (GraphTunnel, Tu, UFU), lab_benign. No part of this changes during the test.

## 2. What is already decided before any scoring

- The detector is frozen (section 1). **No retraining, no threshold change**, for any result.
- **v3+v6 is reported beside v13 on every dataset and in every table**, so the comparison a reader
  needs is always present.
- Each dataset below is **scored once**. The result is reported **whatever it is** — a failure is
  reported as a failure, exactly as v12 and v13's development failures were.
- No blind data is used to tune anything. The dev-data rehearsal (section 5) uses only data already
  used to build v13, purely to confirm the pipeline reproduces the committed numbers.

## 3. Adoption rules (all required; a single miss keeps v3+v6 final)

v13 is adopted as the final system **only if all** of these hold. "New device" = each CTU-SME-11
benign device in section 4 that is present and processed.

1. **MALICIOUS false alarms < 1%** of judgeable benign units on **each** new device.
2. **REVIEW < 5 per source per day** on **each** new device.
3. **At least 80% of the held-out dictionary-word TXT tunnel runs are MALICIOUS** (lab v2, section 4;
   every lab v2 run is held out — v13 never saw lab v2).
4. **No lab run that v3+v6 flags MALICIOUS is lost by v13** — for every lab v2 run (any tool) that
   v3+v6 calls MALICIOUS, v13 must also call it MALICIOUS. **This does NOT hold by construction:** v13
   is not purely additive — it **downgrades some v6 MALICIOUS alerts** (the plain uniqueness floor
   suppresses a v6 alert whose unit uniqueness is below 0.45) and it applies a **scope filter** that
   can force a unit to BENIGN. Either can turn a v3+v6 MALICIOUS into a v13 non-alert. The rule is
   therefore a real, measured check, and a loss is a real failure. (See the amendment of 2026-12-22.)

If all pass: v13 is frozen for good (its reference and joblib hashes are committed), the report,
dossier and dashboard are updated to present v13 **beside** v3+v6, and the **GraphTunnel REVIEW
limitation (236 REVIEW per source-day, from the frozen v3/v6 layers) stays disclosed** as a known
limitation. If any fails: v13 is **not** adopted, not retuned; v3+v6 stays final; the result is
reported.

The **A-only dictionary-word tunnel** (section 4) is **outside** these rules: it is reported
**separately** as a known weakness (a word tunnel that asks only A records carries the least data and
is the hardest case), and its result never counts toward adoption.

## 4. Data

### 4.1 CTU-SME-11 new benign devices (real benign, scored once)
Location `data/raw/ctu_sme_11/` (git-ignored). Both archives are present:

| Device | Archive | sha256 |
|---|---|---|
| Windows7full-2 | `CTU-SME-11_Experiment-VM-Microsoft-Windows7full-2_v1.0.0.tar.bz2` | `d93fa7429a4b4dc3b19bbf0816beefc7d529f0a385e73d92da548e83769487a8` |
| Nokia-TA1043-1 | `CTU-SME-11_Hardware-Smartphone-Android-Nokia-TA1043-1_v1.0.0.tar.bz2` | `d2d05f66d83c44df58b59fb01de9bf7416989fe1da45fc037250bf4b4d6d6740` |

These sha256 values are computed locally and pinned here; the repository holds no published Zenodo
manifest to cross-check them against, so they fix *which bytes were scored*, not third-party
provenance. The archives are 7.3 GB and 5.5 GB. If either is missing at scoring time, that is stated
and the rest proceeds. Processing is **identical
to test 2** (`docs/blind_test_protocol_v11_test2.md`, `src/data/build_ctu_sme11.py`): the `.tar.bz2`
is **streamed**, only the Zeek `dns.log.labeled` members are read, pcaps are never extracted or
written; output is a git-ignored parquet; **only counts and rates ever leave it** — no query name or
address is committed. This step is **profiling only** (unit counts, label distribution); detector
scoring for adoption happens only after this protocol is committed and the pipeline is rehearsed.

**Labelling rule (same as test 2).** A unit is (device, registered domain, hour). A unit counts toward
the false-alarm denominator only if **every** query in it is labelled Benign; mixed and unlabelled
units are excluded and reported separately. This traffic has no tunnels, so only rules 1 and 2 are
testable on it.

### 4.2 Lab v2 (prepared now, smoke-tested without scoring; full run later)
A second closed-lab run (`lab/`, same air-gapped design: internal network, no published ports, zone
`lab.test`, collector logs time/source/name/qtype only). Changes from lab v1, fixed here:

- **Benign on many domains.** The benign client queries a **larger set of registered domains** (not
  the handful of lab.test names of v1), at a human pace, so the benign side is not a single domain.
- **Working dns2tcp and ozymandns.** In lab v1 these two emitted no traffic. Lab v2 fixes the client
  invocation and server/zone wiring so both produce tunnel queries; a run that still emits nothing is
  recorded as "no traffic" and cannot count toward rule 3 or 4, exactly as before.
- **Slow tunnels where the run length allows.** Lab v2 runs long enough (`RUN_SECONDS` set so the
  1-query-per-10-minute runs form units); slow runs that still cannot form a unit are a reported
  limitation, not a result.
- **Dictionary-word tunnels with new word lists and seeds, over TXT and over A.** The word pool and
  RNG seed are **new** (different from lab v1's 15-word list), so these runs are genuinely unseen. Two
  variants: **TXT** (counts toward rule 3) and **A-only** (reported separately, section 3).

**Fixed number of runs per tool (lab v2 schedule).** Run numbers are stable; v13 is frozen so there is
no train/test split — **every run is held out**.

| Tool / variant | Runs | Modes |
|---|---|---|
| iodine | 3 | fast, per_min, burst |
| dns2tcp | 3 | fast, per_min, burst |
| dnscat2 | 3 | fast, per_min, burst |
| ozymandns | 3 | fast, per_min, burst |
| dnsshell | 3 | fast, per_min, burst |
| slow (per_10min) | 3 | iodine, dns2tcp, dnscat2 — one each, only if run length allows |
| words over **TXT** | 5 | fast, per_min, burst, repeat, slow — **new** word list + seed |
| words over **A only** | 5 | same five, A records only — **reported separately** |

**Smoke test (now, no scoring):** build the lab v2 images and bring the lab up briefly only to confirm
each tool — in particular dns2tcp and ozymandns — emits queries and the collector records them. The
collector output of the smoke test is **not scored** and is discarded; only the fact of traffic per
tool is noted here. The full scored lab v2 run happens later, once this protocol is committed.

## 5. Pipeline rehearsal (development data only, before any blind scoring)

Before scoring any of section 4, the full scoring pipeline is run on **data already used to build
v13** and must **reproduce the committed v13 result tables exactly** (`v13_ctu_fp.csv`,
`v13_review_per_src_day.csv`, `v13_lab_detection.csv`, `v13_dev_qtype_heldout.csv`,
`v13_dev_tunnel_safety.csv`, `v13_devnet_fp.csv`, `v13_padding_evasion.csv`). Any difference stops the
test and is reported; it would mean the frozen pipeline no longer behaves as recorded.

## 6. Stop points

- **Stop before scoring** the CTU new devices and before the full lab v2 run. This document is shown
  first.
- The freeze (section 1), the data verification and profiling (section 4.1), the lab v2 preparation and
  smoke test (section 4.2), and the dev-data rehearsal (section 5) are the only steps taken before that
  stop. No adoption decision is made until section 3 is evaluated on data scored once.

## Amendment — 2026-12-22 (committed before any adoption scoring)

Written and committed **before scoring the CTU devices and before any lab v2 run**, at the owner's
request, after review of section 3-4 and the benign-data profile. It corrects errors and pins details.
Nothing here changes a detector; v13 stays frozen as in section 1.

**A1. Rule 4 is not "by construction".** Corrected in section 3 above: v13 downgrades some v6 MALICIOUS
alerts (plain uniqueness floor < 0.45) and applies a scope filter, so a v3+v6 MALICIOUS can become a
v13 non-alert. Rule 4 is a measured check; a loss is a failure.

**A2. Lab v2 run durations (the v1-copied `burst_seconds: 420` was invalid).** A single 420 s cap on a
`per_min` run gives ~7 queries and on a `per_10min` run ~1 query — far too few. Each mode gets its own
duration: **fast/burst 420-600 s; per_min ≥ 1800 s (≥ 30 min, ~30 queries); per_10min ≥ 3600 s** (and
per_10min is excluded from rule 3 anyway, see A4). This is the specification; `schedule_v2.yml` and
`run_client.py` are **brought into line with it when lab v2 is built** (deferred; see "Scoring order"
below). Until then the b61dfac schedule is superseded by this amendment and is not run.

**A3. Every run gets its own registered domain; every word run its own list and seed.** In v1 all runs
share `lab.test`, so v6's 24-hour memory can credit one run's rare-name count with another run's
traffic — a leak between runs. Lab v2 gives **each run a distinct registered domain** (its own zone,
e.g. `r01.test … r28.test`; the resolver must serve them, wired at lab-v2 build time, not now), and
**each word run a distinct word list and RNG seed**, so no two word runs share names. This is the
specification; `schedule_v2.yml` (per-run `zone`, `wordseed`) and `run_client.py` are brought into line
with it when lab v2 is built.

**A4. Rule 3 restated.** Rule 3 is now: **≥ 80% of the held-out dictionary-word TXT tunnel runs are
MALICIOUS, over 12 runs — fast, burst, per_min and repeat, 3 of each.** The **1-query-per-10-minute**
word runs are **excluded** from rule 3, because v13's query-type layer needs **≥ 5 queries in a
10-minute window** (MIN_Q) to score a window at all, which a 1-per-10-min tunnel cannot reach; those
runs are a **known miss, reported separately**, not counted as a pass or a fail. The **A-only** word
tunnel stays separate too (outside the adoption rules, a known weakness).

**A5. "Emulated" runs are labelled.** Runs whose queries are sent by our own `run_client.py` script
rather than by the tool's real client — the DNS-Shell client leg and every `words`/fixed-name/paced
variant — are recorded with `emulated: true` in the manifest and reported as emulated; runs driven by
the real tool binary (iodine, dns2tcp, dnscat2, OzymanDNS in fast/burst) are `emulated: false`.

**A6. The new CTU devices are NOT independent of v13's calibration — disclosed.** Both new devices are
from the **same capture (CTU-SME-11, DOI 10.5281/zenodo.7958259)** and span **2023-02-20…02-26**, which
**overlaps** the days v13 used to calibrate its query-type layer (CTU-early = 2023-02-20…02-23). They
are **different hosts** (Windows7full-2, Nokia-TA1043-1) from the calibration hosts (Windows7AD,
iPhone-Xs), so their traffic was not in the fit; but same network and overlapping dates mean a pass is
**near-domain, not fully independent** evidence, and this is stated wherever the result is reported.
**Labels are used, not assumed:** the profile shows Windows7full-2 = 73,950 Benign + **2 Unknown**;
Nokia = 47,928 Benign. A unit counts toward the false-alarm denominator **only if every query in it is
labelled `Benign`**; any unit containing a non-`Benign` query (Unknown, Malicious or unlabelled) is
**excluded and reported separately** — the same rule as test 2.

**REVIEW per source per day — exact definition.** Take the units the detector decides **REVIEW**. For
each, the day is `floor((hour × 3600 + t0) / 86400)` (t0 = first timestamp of the device), i.e. the
calendar day of the unit's hour. Group the REVIEW units by (source, day), count per group, and report
the **maximum** count over all (source, day) groups. This is exactly `rev_per_src_day` in the committed
scorers (`src/experiments/score_v13.py`). Rule 2 passes iff that maximum is **< 5** on the device.

**A7. Frozen files v13 depends on, with git blob hashes** (in addition to v13's own files in section 1;
all unchanged):

| Package | File | git blob |
|---|---|---|
| v3 | `src/v3/__init__.py` | `df14fd2ec6716458ddd8db58115fed5a45324fcb` |
| v3 | `src/v3/core.py` | `50e3b01e4fccb290608479010f9420c2642b56af` |
| v3 | `src/v3/final.py` | `f8595a422e0bc0e0bb2b10a385b5ba20a2b2fd08` |
| v3 | `src/v3/pipeline.py` | `f88e73d535c2af277ec572adb685a4ea547cba42` |
| v6 | `src/v6/__init__.py` | `b4c51756fc6e079d39e6ead110d581e89769ee12` |
| v6 | `src/v6/core.py` | `c27ae0013607cc3fefbbdae2091608f70c8a5f3e` |
| v6 | `src/v6/final.py` | `b8485729fa153734c2531996601af6848fc3ff79` |
| v6 | `src/v6/select.py` | `5b31aebff38c67ee914d271881b155b94178ebc3` |
| v11 | `src/v11/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` |
| v11 | `src/v11/core.py` | `4124196f33081d465124aaa5f5035e43a1bc0b21` |
| v11 | `src/v11/final.py` | `4f30333dba7e63ac244f31e1cb634b418380bc97` |
| v12 | `src/v12/__init__.py` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` |
| v12 | `src/v12/core.py` | `cff25253a9be8a9882df3122126be150e5019da3` |
| v12 | `src/v12/final.py` | `0afc7ce2753d2df60f49e2eea7c7f15b16497fe5` |

(v13 also transitively depends on frozen v4/v5/v8/v10 and the live engine; the four packages above are
listed because the owner named them. All are byte-identical to the committed tree.)

**A8. False alarms reported twice (scope caveat).** The profile shows most rows on both devices are
NetBIOS (`NB`/`NBSTAT`), the `*` wildcard/ANY query, or `PTR` — names v13's **scope filter may set to
BENIGN automatically** (single-label / reserved). So for **both v3+v6 and v13** the false-alarm rate is
reported **twice**: (a) over **all judgeable benign units** (rule 1, unchanged), and (b) over
**in-scope units only**, each with its **unit count**. If the in-scope units are few, the report says
plainly that a v13 pass is **weak evidence** (v13 may be passing mostly by declaring the traffic out of
scope, not by judging it). v3+v6 does not use the scope filter, so its two numbers differ only by the
denominator.

**Scoring order (unchanged by this amendment):** this amendment is pushed; the two archives are checked
against the **Zenodo-published checksums** (stop on mismatch; **Windows7full-3 is never opened** — it
stays an unseen reserve); then, with ≥ 6 GB RAM free, v3+v6 and v13 are scored **once** on each device,
tables only are committed, and work stops before any lab v2 build or run.
