# Results: detecting DNS exfiltration under traffic shift

This chapter reports what DexGuardDz detects, how it was tested, and where it fails. Every
number here is already in the repository; its source table is named next to it. The
final detector v3+v6 is frozen (2026-12-19); no detector is tuned, scored or changed in
this chapter. SYNTHETIC marks generated names, never captured traffic. The final system
did **not** pass every blind test: the table in section 4 lists each met and each missed
target, and section 10 collects the limitations.

## 1. Problem

An attacker who controls a name server can carry data out of a network inside DNS
queries: each query name is a message to a domain the attacker owns, and the answers
carry data back. The queries look like ordinary name look-ups and leave by the one port
a network almost never blocks. The detection question is not "can a model separate one
lab's tunnel from one lab's benign traffic" — every model does that almost perfectly —
but "does a detector trained on the traffic we have still work on traffic it was never
shown": another tool, another network, another encoding. This chapter is organised
around that question. A detector is only called successful on a test that was **blind**:
frozen, with its target written down, before the test data was seen.

## 2. Method

**Data.** Training: CIC-Bell-DNS-EXF-2021 (tool: DNSExfiltrator). The CIC CSV files do
not contain the exfiltration queries, so labels were rebuilt from the packet captures
(251,568 tunnel queries; a packet rule with 0 matches in benign captures). Independent
and blind tests: UFU-Do53-EXF (dnscat2), Korving-F (iodine, dns2tcp), Bubnov v2
(dnscapy, tuns), Tu et al. (cobaltstrike, det, dnsshell, ozymandns, on campus benign
traffic), GraphTunnel (ten tools, three of them new). DNSTunnel2026 was reserved as a
blind test but could not be scored: its 77.7 million published records carry masked
numbers instead of names. Source: `docs/FINDINGS.md` items 8 and 14.

**Two kinds of detector.** The first is a per-query classifier: it scores one query name
at a time (Logistic Regression, Random Forest, XGBoost). The second judges a window of
traffic — the final system — and is described in section 3.

**Honesty rules.** A test counts as a pass only if the models were frozen and the target
written down before the data was seen. Tests that shaped a later design are labelled
"not blind". Generated names are labelled SYNTHETIC and never presented as captured
traffic. No trained model and no third-party capture is redistributed.

## 3. The final system: v3 and v6

The final detector is **v3 and v6 together** — one alert from either is enough. Neither
was changed after it was frozen (2026-12-19).

**v3** judges 60-second windows. For each window of one source and registered domain with
at least 5 queries it combines a name-shape layer and a volume layer, and alerts only
when **both** agree (the AND rule). Thresholds are percentiles of the training networks.
Five seeds; a window alerts when at least 3 of 5 agree.

**v6** works over hours. It alerts a source-and-domain unit only when several high hours
persist, which is what keeps its false-positive rate low; a single odd hour is at most
REVIEW, never an alert.

**Why both.** On GraphTunnel the name layer alone finds 75% of tunnels and the volume
layer alone raises 21% false positives; requiring both to agree gives 23 of 24 tunnels
at 0.38% false positives (`results/tables/blind_graphtunnel_summary_v3.csv`). v6 adds the
slow, persistent tunnels that a 60-second window cannot see, at under 1% false positives
on every development network.

## 4. Blind tests

A detector earns a claim only here. Source: `results/tables/final_blind_tests.csv`,
`final_v3_tools.csv`, and `docs/FINDINGS.md`.

### 4.0 Every blind test of the final system, met and missed

The final system **v3+v6** was run once, frozen, on each independent dataset below. This is
the summary; each test has its own section with the detail. Source:
`results/tables/blind_tests_overview.csv` (each row cites the table it is copied from).
**The final system does not pass every target.** It meets the false-alarm target on a phone
and on the author's own traffic (both layers); on a real ISP only its **v6 layer meets it
(0.48%)** while its **v3 layer misses it (1.34%)** — so the system did not meet the target
there as a whole; and it misses the target on a corporate Windows host and on the GraphTunnel
wildcard probe.

| Test | Detector | Target | Result | Verdict |
|---|---|---|---|---|
| GraphTunnel (10 lab tools, 3 new) | v3 (AND) | detect ≥80% | 23 of 24 tunnels (95.8%) | **met** |
| GraphTunnel benign (script) | v3 (AND) | FP <2% | 0.38% of 3,815 windows | **met** |
| GraphTunnel wildcard probe | v3 (AND) | not alerted | 5.83% of 515 windows alerted | **missed** |
| Belgrade ISP benign (real) | v6 | FP <1% | 0.48% of 860,781 units | **met** |
| Belgrade ISP benign (real) | v3 (AND) | FP <1% | 1.34% of 600,776 windows | **missed** |
| Belgrade ISP attack domains | v6 | recall (no pre-set target) | 11.0–91.7% MALICIOUS by domain | reported |
| Own capture benign (real) | v3 (AND) | FP <2% | 0.00% of 1,916 windows | **met** |
| Own capture benign (real) | v6 | FP <1% | 0.75% of 1,070 units | **met** |
| Own capture SYNTHETIC tunnels | v6 | recall ≥80% | 80.0% (240/300) | **met** |
| Own capture SYNTHETIC tunnels | v3 (AND) | recall ≥80% | 0.0% (0/300) | **missed** |
| Lab test 1, short bursts | v3+v6 | detect ≥80% | 2 of 7 runs MALICIOUS (3/7 with REVIEW) | **missed** |
| Lab test 1 benign (script, n=2) | v3+v6 | FP <1% | 2 of 2 units MALICIOUS (weak evidence) | **missed** |
| CTU-SME-11 Windows7AD benign (real) | v3+v6 | FP <1% | 1.63% of 8,400 units | **missed** |
| CTU-SME-11 iPhone-Xs benign (real) | v3+v6 | FP <1% | 0.00% of 874 units | **met** |
| CTU-SME-11 Windows7full-2 (v13 adoption) | v3+v6 | FP <1% | 16.08% of 423 units (0% on real DNS) | **missed** |
| CTU-SME-11 Windows7full-2 (v13 adoption) | v13 | FP <1% and REVIEW <5/src/day | 0.00% but 9 REVIEW/src/day | **missed** (REVIEW rule) |
| CTU-SME-11 Nokia-TA1043-1 (v13 adoption) | v3+v6 & v13 | FP <1% and REVIEW <5/src/day | 0.00% and 0 REVIEW | **met** |

The lab benign is a script and n=2, which the protocol (`docs/blind_test_protocol_v11.md`
§1) states plainly is weak evidence; the real benign evidence is the ISP, the phone and the
author's own capture. Sections 4.1 and 7–9 give the detail.

| Test | Detector | Tools | Found | False positives | Target | Verdict |
|---|---|---|---|---|---|---|
| GraphTunnel | **v3, both layers (AND)** | 10 (3 new) | 23 of 24 tunnels | 0.38% of 3,815 windows | 80% / <2% | **met** |
| GraphTunnel | v5, 24-hour count | same | 24 of 24 tunnels | 1.11% of source-domain-hours | <1% | **missed (by 0.11)** |
| Bubnov v2 | name layer only | dnscapy | 97.8% of names | 3.1% | ≥90% | **met** |
| Bubnov v2 | name layer only | tuns | 56.7% of names | 3.1% | ≥90% | **missed** |
| Tu et al. | v2, both layers | cobaltstrike, det, dnsshell, ozymandns | 10 of 11 tunnels | 11.4% of campus windows | <1% FP | **missed (FP)** |
| Korving-F | robust per-query | iodine | 20.8–20.9% of names | no benign traffic | — | **failed** |
| Korving-F | robust per-query | dns2tcp | 1.0–2.9% of names | no benign traffic | — | **failed** |
| UFU-Do53-EXF | per-query (not blind) | dnscat2 | LogReg 99.95% / trees 70.8–71.5% | 1.7–3.9% | — | trees fail |
| DNSTunnel2026 | v3 | SmoothFlow | — | — | — | **not scorable (masked names)** |

Reading guide. "Names" and "tunnels" are different units: a detector can miss most of a
tunnel's names and still notice the tunnel. The per-query failures on Korving-F are
explained by name length — 79% of iodine and 99% of dns2tcp names are short polling
messages (8–10 characters before the domain), and recall tracks the share of long names.
All tunnels come from laboratories; three tools have only one or two tunnels, so one
tunnel is 50 or 100 points. The Tu benign traffic is campus; the GraphTunnel benign
traffic is a script that queries popular domains, not people.

**v3, one tool and one network held out together (not blind; shaped by the Tu failure).**
Target: 80% of each tool's tunnels alerted in every fold, false positives under 2%.

| Held-out tool (tunnels) | without CIC | without UFU | without Tu | Highest FP | Target |
|---|---|---|---|---|---|
| DNSExfiltrator (13) | 100% | 100% | 100% | 0.24% | met |
| cobaltstrike (6) | 100% | 100% | 100% | 0.18% | met |
| det (1) | 100% | 100% | 100% | 0.20% | met |
| iodine (132) | 84.4% | 100% | 100% | 0.19% | met |
| dnscat2 (21) | 81.0% | 100% | 100% | 0.24% | met |
| dns2tcp (36) | 57.2% | 100% | 100% | 1.01% | **missed** |
| dnsshell (2) | 50% | 100% | 100% | 2.73% | **missed** |
| ozymandns (2) | 50% | 100% | 100% | 0.77% | **missed** |

All misses happen when CIC is the held-out network, because the thresholds then come from
two busier networks. Five of eight tools meet the target in every fold.

### 4.1 Belgrade ISP dataset (real ISP traffic, blind)

The frozen v3+v6 was scored once, blind, on a real ISP capture — 35,074,151 queries over
≈26 hours from 35,989 clients, with exfiltration confined to three attacker domains. The
protocol was fixed before scoring (`docs/blind_test_protocol_belgrade_isp.md`); nothing was
trained or threshold-changed. v6 set its limit from this network's own first-half baseline
(its frozen procedure). Benign false positives are measured on the benign traffic only, and
recall on the attack traffic only; the scored half is the last 14 hours.

**Benign false positives (scored hours).**

| detector | unit | units | alerts | FP rate | target <1% |
|---|---|---|---|---|---|
| v6 | source-domain-hour | 860,781 | 4,126 | **0.48%** | **met** |
| v3 | 60-second window | 600,776 | 8,070 | **1.34%** | **missed** |

Combined, **1.01%** of the 27,535 judgeable benign clients raised at least one alert, at
**0.03 REVIEW per client per day**. v3's miss is its known weakness: the ISP's benign traffic
is full of long machine-generated DNS-blocklist look-ups that the name layer mistakes for
tunnels; v6's persistence rule holds under the 1% target.

**Tunnel recall, per attack domain** (scored hours; domain is the tool proxy — the dataset
documents the tools as iodine and DNSExfiltrator, mapping inferred):

| domain (clients) | v3 window MALICIOUS | v6 unit MALICIOUS | v6 MALICIOUS-or-REVIEW |
|---|---|---|---|
| `dnsresearch.ml` (2) | 93.6% | 91.7% | 100% |
| `e5.sk` (140) | 60.7% | 13.8% | 15.9% |
| `mcafee.com` (91) | 53.1% | 11.0% | 16.2% |

The separate low-entropy variant (attack-only, `dataset_modified`) largely evades the name
layer (v3 32.6% of windows) and is recovered mostly by volume/persistence (v6 42.9%
MALICIOUS, 85.7% MALICIOUS-or-REVIEW). *Source:* `results/tables/blind_belgrade_isp_*.csv`.
*Provenance:* DNS Exfiltration Dataset, University of Belgrade, Mendeley Data V3, 2023,
doi:10.17632/c4n7fckkz3.3, CC BY 4.0; companion paper doi:10.1007/s10207-023-00723-w. Not
redistributed. *Caveat:* `e5.sk` and `mcafee.com` attack traffic is spread across 100+
clients (not single-host tunnels), so their lower recall likely reflects partly tunnel-like
traffic; the label is not recoverable from client IP, and v3+v6 never use domain or IP as a
feature.

## 5. Attacker capacity

How much an attacker can move without an alert, under the final system (v6), in bytes per
day. "new" = a fresh never-seen name each time; "set" = reuse from a fixed pool of N
names; "burst" = speak only in short windows. Source: `results/tables/v6_capacity.csv`.

| Strategy | What the attacker does | Room per day (v6) |
|---|---|---|
| steady, fresh names | one new name per interval | ≈ 13–39 KB/day (bytes_long_names) across networks; ≈ 4–5 KB/day with word-length names |
| fixed set of ≤128 names | reuse names so none looks rare | up to ≈ 5 KB/day; collapses once the set is large and re-queried |
| burst, 3 h in 6 | speak only in short windows | ≈ 396 KB/day (bytes_long_names) — the widest hole |

The headline: v6 is cheap on false alarms but leaves a short-burst hole (about 396 KB a
day for a 3-hour-in-6 pattern). v5 was tighter against steady tunnels (3–5× less room)
but missed its false-positive target on GraphTunnel. Closing the burst hole is exactly
what v7–v10 tried, and failed, to do.

## 6. v7–v10: pre-registered failures

Each of these was a plan to close the short-burst hole, written down with a target before
it was built, then tested on development data. None beat v3+v6, and each is reported as a
failure. They are kept, frozen, and scored for information only. Source:
`docs/FINDINGS.md` items 18–21; report sections 5.23–5.26.

| Detector | Idea | Development result | Why it failed |
|---|---|---|---|
| **v7** | a burst layer for 5–10-minute tunnels, disagreements to REVIEW | detects 45% of tunnels vs 60% for v3+v6; passes <1% FP on only one network (1.36%) | harmless "wildcard" look-ups have the same shape as a burst tunnel when only new names are counted |
| **v8** | count only names that *look encoded* | detects 64% vs 60%, but calls 5.3% of GraphTunnel benign malicious (limit 1%) | the wildcard names there are long and random, so they look encoded too |
| **v9** | one burst = REVIEW, a second within 24 h = MALICIOUS | tool bursts MALICIOUS rise 34%→89% at almost no new FP (0.52%→0.53%), but fails the limit of 5 REVIEW per source-day on GraphTunnel | v3+v6 alone already break that REVIEW limit there (v6 reviews ≈235 wildcard units); v9 adds one |
| **v10** | a layer on how the *set* of names in a window is built (label sizes, template, alphabet, counters, shared parts, encoded share) | fails: GraphTunnel FP 0.99%→3.63%; ozymandns 76% (target 80%) | 6 of 8 features failed the shortcut/leak checks; even with all of them the design only reaches 62% detection |

A design flaw found in v10 and recorded honestly: its per-layer limits compared the raw
scores of separately-fitted models, which have no common scale, so the layer's firing was
accidental rather than calibrated. v3 avoids this by comparing percentiles. This is
documented in `docs/v10_error_analysis.md`.

The lesson across v7–v10 is consistent: the short-burst signal (a run of new, encoded-
looking names in a few minutes) is shared by benign wildcard/CDN traffic, so every layer
that catches more bursts also raises more false alarms. v3+v6 remains the final system
because it refuses to pay that price.

## 7. Own-traffic blind test

The final system was run once, blind, on 48 hours of the author's own captured DNS traffic
(59,372 queries, 603 distinct names; query names and timestamps only — no addresses,
payloads, or answer data; `blind_own_counts.csv`). The protocol was frozen before capture
(`docs/blind_test_protocol_own.md`), and SYNTHETIC adversarial tunnels were injected at a
fixed seed so the test also measures recall. The scoring pipeline was dry-run end to end on
a synthetic fixture first. Only counts and rates are reported — never a name, domain, or
address from the real traffic. Source: `results/tables/blind_own_summary*.csv`.

**False alarms on the real benign traffic.**

| Detector | Unit | Units | Alerts | FP rate | Target | Verdict |
|---|---|---|---|---|---|---|
| v3 (AND) | 60-second window | 1,916 | 0 | **0.00%** | <2% | **met** |
| v6 (persistence) | domain and hour | 1,070 | 8 | **0.75%** | <1% | **met** |
| v5 (count) | domain and hour | 1,070 | 19 | 1.78% | <1% | **missed** |

**Recall on the SYNTHETIC injected tunnels** (300 tunnels).

| Detector | Tunnels alerted | Recall | Target | Verdict |
|---|---|---|---|---|
| v6 (persistence) | 240 of 300 | **80.0%** | ≥80% | **met** |
| v3 (AND) | 0 of 300 | **0.0%** | ≥80% | **missed** |

v6 meets both its targets on the author's own machine — the first real benign evidence that
its false-alarm rate holds off a scripted test set. v3 sees none of the injected tunnels:
they are slow and sparse, below the 5-queries-a-minute floor a 60-second window needs. This
is one home PC, not a network.

## 8. Closed-lab blind test (lab test 1)

A closed Docker lab (`lab/`, internal network, no published ports, zone `lab.test`) ran
five real tunnelling tools — iodine, dns2tcp, dnscat2, OzymanDNS and DNS-Shell — plus a
dictionary-word tunnel, against a BIND resolver for 3 hours, with a benign client and a
collector that logs only timestamp, source, query name and query type (no payload, no
rcode, no response size — BIND's query log carries none of those, so v11's rcode and
size features are marked missing, a limitation, not a result; `blind_test_protocol_v11.md`
§7–8). The benign traffic is a script, which the protocol states is **weak evidence**; the
real benign evidence is sections 7 and 9. Source: `results/tables/lab_v11_detection.csv`,
`lab_v11_fp.csv`.

**Detection on the measured runs (final system vs. the v11 query-type layer).**

| Detector | Runs MALICIOUS | with REVIEW | Target | Verdict |
|---|---|---|---|---|
| v3+v6 (final) | 2 of 7 | 3 of 7 | ≥80% of runs | **missed** |
| v11 (v3+v6 + query-type) | 7 of 7 | 7 of 7 | ≥80% of runs | met on measured tools |

**False alarms on the lab benign client.**

| Detector | Units | MALICIOUS | FP rate | Target | Verdict |
|---|---|---|---|---|---|
| v3+v6 | 2 | 2 | 100% (n=2) | <1% | **missed (weak, n=2)** |
| v11 | 2 | 2 | 100% (n=2) | <1% | **missed (weak, n=2)** |

The lab is where the final system is weakest: on the short 5-to-10-minute bursts it was
built to probe, **v3+v6 alerts on only 2 of the 7 measured runs — 5 of 7 were missed**
(3 of 7 reach at least REVIEW). The v11 query-type
layer (frozen on the odd runs, scored here on the held-out even runs) raises every measured
run to MALICIOUS — its one clear win. But v11 is **not adopted**, for two reasons recorded
below in §8.1. The lab benign is 2 units and both are flagged; with n=2 and a scripted
client this is weak evidence either way, and the own-capture and CTU benign carry the real
false-alarm result.

### 8.1 v11 (frozen and blind-tested, not adopted); v12 and v13 (development only)

**v11** (v3+v6 plus the query-type layer) was **frozen and blind-tested twice**: on the
held-out lab (blind test 1, §8) and on CTU-SME-11 real benign traffic (blind test 2, §9).
It had **two successes**: lab detection — **7 of 7 measured runs MALICIOUS**, where v3+v6
alone reached 2 — and it **met the false-alarm target on the CTU iPhone-Xs (0.11%**, under
1%; §9). But it **missed its other targets, each recorded**:

1. **Lab benign false alarms:** 2 of 2 lab benign units MALICIOUS (100%, target <1%; weak
   evidence, n=2, scripted client) — `lab_v11_fp.csv`.
2. **The wildcard-probe target could not be tested:** no wildcard units were captured in the
   run (`lab_v11_fp.csv`, `wildcard_units` = 0), so "wildcard not alerted" is neither met nor
   failed.
3. **Two tools could not be measured:** dns2tcp and OzymanDNS produced no traffic in the
   3-hour run (`lab_v11_detection.csv`, status "no traffic"), and the 1-query-per-10-minute
   slow tunnels were too sparse to form units (protocol §7), so the detection claim covers
   only iodine, dnscat2, DNS-Shell and the word tunnel.
4. **Real corporate benign false alarms:** on CTU-SME-11 Windows7AD (§9) v11's false-alarm
   rate is **1.71%**, worse than v3+v6's 1.63% and over the <1% target.

Because v11 adds false alarms on a real network without a validated detection gain, it is
**not adopted** and **v3+v6 stays the final system.**

**v12** and **v13** were two further attempts, built and scored on **development data only**;
they are **not validated and not part of the final system — future work.** v12 failed its
pre-registered development gates (`docs/v12_dev_pass_conditions.md`). v13
(`docs/v13_dev_pass_conditions.md`) **met its limits on both CTU devices** — on Windows7AD the
false-alarm rate fell to 0.84% and the REVIEW load to 3 per source-day, and iPhone-Xs stayed
clean. It was still not frozen for two reasons that are **not of its own making**: on
GraphTunnel the held-out benign REVIEW load is 236 per source-day, produced by the **frozen
v3/v6 layers**, which v13 may not change; and the CIC gate **could not be tested**, because
that development network was never processed into the raw-name dataset. No blind data was
scored with v12 or v13.

## 9. CTU-SME-11 real-benign blind test (test 2)

The frozen final system was run once on real benign traffic it had never seen: the Zeek
`dns.log.labeled` of two CTU-SME-11 devices (DOI 10.5281/zenodo.7958259, CC BY 4.0) —
a Windows 7 Active-Directory host and an iPhone Xs. The protocol was pre-registered before
scoring (`docs/blind_test_protocol_v11_test2.md`); v11 was not retrained and no threshold
was changed. Units are (device, registered domain, hour); a unit counts toward the
false-alarm rate only if every query in it is labelled benign. Mixed and unlabelled units
are excluded from the denominator (Windows7AD: 1 mixed, 1,033 unlabelled; iPhone-Xs: none).
This traffic contains no tunnels, so only the false-alarm target is testable.

| Device | Detector | Benign units | MALICIOUS | FP rate | Target | Verdict |
|---|---|---|---|---|---|---|
| Windows7AD | v3+v6 | 8,400 | 137 | 1.63% | <1% | **missed** |
| Windows7AD | v11 | 8,400 | 144 | 1.71% | <1% | **missed** |
| iPhone-Xs | v3+v6 | 874 | 0 | 0.00% | <1% | met |
| iPhone-Xs | v11 | 874 | 1 | 0.11% | <1% | met |

**Both v3+v6 and v11 missed the <1% false-alarm target on the Windows7AD host.** v11 is
marginally worse than v3+v6 there (1.71% vs 1.63%), so its query-type layer does not close
the gap and slightly widens it. On the iPhone both detectors meet the target. The
Windows7AD false alarms come almost entirely from v6's burst rule firing on high-volume
benign look-ups to Google service domains (`gvt2.com`, `googlesyndication.com`,
`googlevideo.com`) and on NetBIOS single-label queries — only 2 source hosts and 4
registered domains — while v11's query-type layer adds a handful of alerts on mDNS
service discovery (`_tcp.local`, PTR+TXT). Both devices are now development data.

### 9.1 Conditional-adoption test of v13 on two further CTU-SME-11 devices

v13 (the last extension attempt) was given a pre-registered conditional-adoption protocol
(`docs/blind_test_protocol_v13_extension.md`, amended 2026-12-22): freeze v13, score it once
beside v3+v6 on two *new* benign CTU-SME-11 devices, and adopt it only if it meets every rule
on every device — (1) MALICIOUS false alarms <1%, (2) REVIEW <5 per source per day, plus two
lab rules (3–4) that depend on a lab run that was not built. Both archives' MD5 matched the
values published on Zenodo before scoring. Each device was scored once; nothing was retrained.
These devices share the CTU-SME-11 network and overlap the v13 calibration dates (2023-02-20…26),
so they are a *near* domain, not independent.

| Device | Detector | Benign units | MALICIOUS | FP rate | REVIEW/src/day | Rule 1 (<1%) | Rule 2 (<5) |
|---|---|---|---|---|---|---|---|
| Windows7full-2 | v3+v6 | 423 | 68 | **16.08%** | 3 | **missed** | met |
| Windows7full-2 | v13 | 423 | 0 | **0.00%** | **9** | met | **missed** |
| Nokia-TA1043-1 | v3+v6 | 333 | 0 | 0.00% | 0 | met | met |
| Nokia-TA1043-1 | v13 | 333 | 0 | 0.00% | 0 | met | met |

**v13 was not adopted; v3+v6 stays the final system.** On Windows7full-2 v13 meets the
false-alarm rule (0% vs v3+v6's 16.08%) but **fails the REVIEW rule (9 per source per day,
≥5)**; adoption needs every rule on every device, so one miss is decisive (and rules 3–4
await a lab run that was not built). Three measured facts qualify the comparison:

- **v3+v6's 16.08% on Windows7full-2 is not a real-DNS failure.** All 68 alarms are local
  name-service noise — 66 single-label (LLMNR-style) lookups and 2 NetBIOS — from one host;
  **0 are real DNS.** v3+v6's false-alarm rate on real-DNS units alone is 0.00% here (0/72),
  and 0.00% on Nokia (0/241); the only real-DNS false alarms in this family are on Windows7AD
  (1.52%, 116/7,607 — the bulk of its 1.63%). The v6 burst rule misfires on Windows single-label
  name resolution, which is not DNS tunnelling traffic.
- **v13 reaches 0% by scope, not by judging better.** Only 115 of 423 benign units are in
  scope; v13 forces the other 73% to BENIGN with its scope filter and clears all 68 v6 alarms
  via scope + the uniqueness floor. Per the amendment's weak-evidence clause, a v13 pass that
  rests on declaring most traffic out of scope is weak evidence.
- **v13's REVIEW rule failure comes from its retrained query-type layer, not the downgrade.**
  Of v13's 14 REVIEW units, 5 carry a weak v6 signal (v3+v6 also called these REVIEW) and 9
  come from the query-type layer on units v3+v6 called BENIGN; those 9 land on one source-day
  and are the max of 9. (Counts: `results/tables/v13_adopt_fp.csv`, `ctu_v2_review_audit.csv`,
  `ctu_v2_v6_fp_classes.csv`, `ctu_v2_real_dns_fp.csv`, `ctu_v2_v13_review_origin.csv`.)

## 10. Limitations

- **False alarms on a corporate Windows network.** On the CTU-SME-11 Windows7AD host v3+v6
  raises 1.63% of benign units as MALICIOUS, and on a second Windows host (Windows7full-2)
  **16.08%** (§9, §9.1) — both over the <1% target. The cause is v6's burst rule firing on
  Windows name-service traffic: high-volume look-ups to Google service domains, NetBIOS, and
  single-label (LLMNR-style) queries. On real-DNS units alone the rate is far lower (0.00% on
  Windows7full-2 and Nokia, 1.52% on Windows7AD), so this is a Windows name-service artefact
  rather than a real-DNS failure, but it is severe where that traffic is present. Active-Directory /
  Windows telemetry is a known false-alarm source; a human must triage.
- **High REVIEW volume on GraphTunnel.** On GraphTunnel's benign traffic v6 puts ≈235
  source-domain-hour units into REVIEW (the wildcard/CDN look-ups), and held-out benign there
  reaches 236 REVIEW per source per day — far above the 5-per-source-day load a reviewer can
  absorb. REVIEW never alerts, but the queue is not free; this is why every v7–v13 attempt to
  tighten the burst layer failed on REVIEW or false alarms.
- **Short 5-to-10-minute bursts are mostly missed by the final system.** In the closed lab
  v3+v6 raised an alert on only **2 of the 7 measured runs — 5 of 7 were missed** (§8); v6
  needs several high hours, and a 60-second window needs ≥5 queries a minute. The burst hole
  (≈396 KB/day) stays open.
- **Query padding evades the rare-name count.** An attacker who pads a tunnel with repeated
  benign names drives its rare-name share down: in the v13 development test 500 benign pads
  took a 30-query unit's uniqueness from 1.0 to 0.058 (`v13_padding_evasion.csv`). It still
  scored MALICIOUS there, but only because the per-query name model (v3) caught the random
  names, not because the count held — so a padded *and* word-based tunnel would evade both.
- **All tunnels are from laboratories.** Three tools have one or two tunnels, so a single
  tunnel is worth 50 or 100 percentage points. Fast lab tunnels are easier than a careful
  real attacker.
- **v3 cannot see a tunnel that sends fewer than 5 queries a minute**, and it depends on
  the networks that set its thresholds — most misses occur when the busiest network is
  held out.
- **Names made of ordinary dictionary words defeat every per-query model** (2.5% found by
  LogReg, 0% by the trees, unless a chunk number is present). SYNTHETIC, scored offline,
  cut to 41 characters; no real tool was run (`docs/FINDINGS.md` item 4).
- **Benign test traffic is often a script, not people** (GraphTunnel), or a single campus
  (Tu). Low false-positive rates on a script may not hold on a real network — which is the
  whole point of the own-traffic and lab tests still outstanding.
- **CIC names are visible only to 41 characters** (captures cut at 96 bytes), and CIC
  labels come from the project's own packet rule.
- **The short-burst hole remains open** (≈396 KB/day under v6). Seven detectors (v7–v13)
  were built to close it and none was adopted, each for a different reason recorded in its
  own outcome (§6 for v7–v10, §8.1 for v11–v13): v7 and v8 raised false alarms on
  GraphTunnel's wildcard look-ups, v9 and v13 broke a REVIEW limit that the frozen v3/v6
  layers already break on GraphTunnel, v10 raised GraphTunnel false alarms (0.99%→3.63%) and
  left OzymanDNS detection below target (76%, target 80%), v11 added false alarms on a real
  corporate network, and v12 failed its development gates.
