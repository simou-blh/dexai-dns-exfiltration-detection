# Results: detecting DNS exfiltration under traffic shift

This chapter reports what DEXAI detects, how it was tested, and where it fails. Every
number here is already in the repository; its source table is named next to it. Two
results are not yet filled in — the test on the author's own traffic and the closed
lab — and are marked as placeholders. SYNTHETIC marks generated names, never captured
traffic.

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
| steady, fresh names | one new name per interval | ≈ 13–39 KB/day (bytes_words) across networks |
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

## 7. Own-traffic blind test (placeholder — runs until Monday 2026-12-22, 15:20)

The final system is being run once, blind, on 48 hours of the author's own captured DNS
traffic (query names and timestamps only; no addresses, payloads, or answer data were
recorded). The protocol was frozen before capture (`docs/blind_test_protocol_own.md`),
and SYNTHETIC adversarial tunnels are injected at a fixed seed so the test also measures
recall. The scoring pipeline was dry-run end to end on a synthetic fixture before the real
run (`scripts/score_own_capture.ps1`, `tests/fixtures/own_capture_sample/`).

> **To be filled in after Monday 15:20.** Per detector and rule: units, false-alarm rate
> with Wilson interval, whether the <2% (v3) / <1% (v5, v6) target was met; and the share
> of injected SYNTHETIC tunnels alerted (v6 target ≥80%). Only counts and rates will be
> reported — never a name, domain, or address from the real traffic.

## 8. Closed-lab blind test (placeholder — lab built, not yet run)

A closed Docker lab (`lab/`, internal network, no published ports, zone `lab.test`) runs
six real tunnelling tools — dns2tcp, dnscat2, OzymanDNS, DNS-Shell, dnscapy-style and
iodine-style clients — against a BIND resolver, with benign and wildcard traffic, and a
collector that logs only timestamp, source, query name, qtype, rcode and size (no
payload). The v11 protocol (`docs/blind_test_protocol_v11.md`) adds qtype mix,
NXDOMAIN-rate and response-size features and a leave-one-tool-out blind test. The lab is
built but has not been started, to avoid adding DNS traffic to the running own-capture.

> **To be filled in after the lab is run.** Per tool: tunnels alerted (target ≥80%),
> false-positive rate on benign + wildcard traffic (target <1%), and whether wildcard
> traffic is correctly not alerted.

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

## 10. Limitations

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
- **The short-burst hole remains open** (≈396 KB/day under v6); four attempts to close it
  failed on false alarms.
