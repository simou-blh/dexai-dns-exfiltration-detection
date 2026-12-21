# Pre-registration: v11 blind test 2 — real benign traffic (CTU-SME-11)

Written and committed on 2026-12-21, **before any scoring**, at the owner's request. v11 is **frozen**: the
model, its features and its two thresholds do not change (no retraining, no recalibration). This file fixes
what is scored and how, before the numbers are seen. The results of blind test 1 (the closed lab) and its
missed targets stand and are repeated in every report; this test does not replace them.

## 1. What this test is, and why it was added
Blind test 1 measured false positives on the **generated** lab benign client. Section 1 of
`blind_test_protocol_v11.md` already calls that weak evidence: the lab collapses every name to the single
registered domain `lab.test`, its benign client queries only a handful of names and one wildcard probe, and
every query is type A. Blind test 2 replaces that with **real benign traffic**: CTU-SME-11, a labelled
capture of a small/medium enterprise, with real browsing to thousands of registered domains and the full
spread of real query types. This is the kind of benign evidence section 1 of test 1 said actually matters.

**Dataset.** CTU-SME-11, Stratosphere Laboratory, CTU University. doi `10.5281/zenodo.7958259`, licence
**CC BY 4.0**. Two device archives are used, both held out of Git (`data/raw/ctu_sme_11/`, git-ignored),
and their md5 checksums were verified against the Zenodo record before use:
- **Windows7AD-1** (Experiment VM, Windows 7, Active Directory) — `c97f72da16c46c5176bac52ad2101f0f`.
- **iPhone-Xs-1** (hardware smartphone, iOS) — `310df13a49e1c905ecdc865f61d6ac3d`.
Only each archive's Zeek `dns.log.labeled` members are read (streamed, one per day directory); the pcaps are
never extracted. Nothing but counts and rates is ever committed: no query name, no address.

**Profiles (read before scoring, reported as fact):**
- **Windows7AD-1:** 274,650 DNS rows, 7 days (2023-02-20 … 2023-02-26), 23 internal sources.
  Labels: Benign 267,924; Unknown 6,711; Malicious 15. Query types include many Windows "other"-bucket
  types — NetBIOS (NB) 18,682, ANY (`*`) 3,571, SOA 3,552, TKEY 1,465 — so real benign here carries a real
  `share_other`, unlike the lab's all-A benign.
- **iPhone-Xs-1:** 32,014 DNS rows, 7 days, 1 source. Labels: Benign 32,014 (no Malicious, no Unknown).
  Query types PTR-dominated (22,978), then A, HTTPS, AAAA, a little SVCB; TXT only 11.

## 2. Targets (same as test 1)
The test-1 targets stand unchanged (`blind_test_protocol_v11.md` section 4). CTU-SME-11 is benign capture
with no injected DNS tunnels, so this test exercises only the **false-positive** targets:
1. **Alert false positives under 1% of units**, now on real benign traffic, per device, for v11 and for v3+v6.
   (The own-traffic target of test 1, "under 1% MALICIOUS on real benign", is the same kind of measure.)
Targets 2 and 3 (each tool / the bursts at ≥80% MALICIOUS, and the wildcard probe not alerted) are about
tunnels and are **not testable on CTU-SME-11**; they remain as reported in blind test 1 (lab), including the
tools that could not be measured there. Every report of this test also states test 1's results and its
missed targets.

## 3. Units, history and the benign-counting rule (fixed before scoring)
- A **unit** is one source, one registered domain and one hour — exactly as the frozen v3, v6 and v11 use.
- **v6's 24-hour history:** v6 calibrates on each device's first day (`DAY = 24 h`); units in the first-day
  baseline are not scored, later units are the **scored** set. The report states how many units are scored.
- **Benign-counting rule for false alarms.** A scored unit counts toward the false-alarm rate **only if every
  DNS query in it is labelled Benign.** A unit with **any** Malicious query is *malicious/mixed* (an alert
  there is not a false alarm). A unit with any **Unknown** query and no Malicious is *unlabelled*. Mixed and
  unlabelled units are **excluded from the false-alarm denominator and reported separately.** The label is
  never imputed.
- **Scoring.** Each device is scored **once**. v11 uses its frozen **main** model (there is no tool to hold
  out on benign data); v3 + v6 are scored on the same units for comparison. For every benign unit a detector
  alerts on, the report records **which layer fired** — v3, v6 or the query-type layer — since the decision
  is additive and any one layer alerting makes the unit MALICIOUS.

## 4. Two devices named, scored once each
- **Windows7AD-1** — scored once.
- **iPhone-Xs-1** — scored once.
Results are reported **whatever they are**; a high false-alarm rate is reported as plainly as a low one.
Tables only are committed (`results/tables/ctu_v11_fp.csv`, `ctu_v11_layers.csv`, `ctu_v11_units.csv`); the
raw capture and any derived per-query file stay git-ignored.

## 5. Planned lab v2 (fixing test 1's weaknesses) — NOT built or run yet
Blind test 1 exposed three lab weaknesses; lab v2 is planned to remove them, and is pre-registered here so
its design is fixed before it exists. It is **not** built or run in this test.
- **Benign on many registered domains:** the benign client visits many real registrable domains with
  realistic query types (A, AAAA, HTTPS, PTR, SRV, and the occasional TXT), so benign units are numerous and
  do not collapse onto a single `lab.test` domain as in test 1.
- **Working dns2tcp and ozymandns clients:** their fast/burst legs actually drive data (so all six tools are
  measurable on the held-out half), replacing the test-1 legs that sent no traffic.
- **New seeds** for payloads and schedule, independent of test 1.
- **Wildcard probe kept and reported separately** from the tunnels, so the wildcard-false-alarm question
  (which the lacking rcode feature left open in test 1) is measured on its own.
Lab v2 will reuse this file's targets and the test-1 targets, and v11 stays frozen for it too.
