# Amendment: detector v9 joins the own-traffic blind test and the Docker lab test

Written and committed on 2026-12-20, at the owner's request, **before any v9 code or result exists, while nobody has read the own-traffic capture and before any lab traffic exists**. It is a separate file: the protocols of v3, v5, v6, v7 and v8 stay as they are, with their targets, expectations and frozen files. v7 and v8 stay failed and documented.

## 1. What is added
- **Detector v9** (`docs/v9_plan.md`, written after this file) = v3 + v6 + abstention on bursts:
  - v3 or v6 MALICIOUS stays MALICIOUS;
  - one burst of encoded names from a source to a domain is **REVIEW, never MALICIOUS**;
  - a second burst from the same source to the same domain within 24 hours is MALICIOUS.
- It is developed on CIC, UFU, Tu, GraphTunnel and Korving-F only. **Its development results are development results, not blind:** it answers the failures of v7 and v8 on these same networks. Only the two tests below are blind.
- v9 is frozen before either test (section 6) and is scored once in each, whatever its development result. If it fails in development, its scores are information only and v3 + v6 stay final.

## 2. Own-traffic test, scored once
- **Order:** v3, v5 and v6; then v7; then v8; then v9, each once, by its own command, with the raw tables committed before the next one and before the interpretation.
- Recorded hours, baseline (first 24 recorded hours, not scored) and units are those of the v8 amendment. Bursts in the baseline count as history.
- **A false positive is a unit called MALICIOUS.** Every query counts as benign. No alert is relabelled.
- **REVIEW per day** = units called REVIEW, by any layer, divided by the scored recorded hours / 24. The REVIEWs of v3 + v6 alone are reported next to it, and the share of units.
- Also reported, without a target: the injected SYNTHETIC tunnels and word bursts of the v7 amendment (same seeds), split into MALICIOUS and REVIEW.

## 3. Docker lab test, scored once
The lab does not exist yet and needs its own protocol, committed before its first run. The rules of section 3 of the v8 amendment hold (closed network, own test domain, invented data, at least 3 tools and 20 burst runs, mean over the tools, failed runs left out before scoring), with one difference: **a burst tunnel is flagged when at least one unit of its domain is MALICIOUS or REVIEW.** The two shares are also reported apart, because REVIEW only asks a person to look.

## 4. Targets, fixed now
1. **Own traffic: under 1% of units MALICIOUS.**
2. **Own traffic: under 5 REVIEW per day.**
3. **Lab: at least 80% of the burst tunnels flagged (MALICIOUS or REVIEW).**

Each is reported as pass or fail. v9 is called successful only if all three pass.

## 5. Expectations, written now
- False positives on own traffic: 0.2 to 2%, about even, nearly all from v3 and v6. The new layer adds at most 0.2 points.
- REVIEW: 2 to 20 per day. I think this target is more likely missed than met, because v6 alone already gives REVIEW for every unit that is high for a short time.
- Lab: 60 to 95% flagged. Tools with encoded names and at least one name every few seconds should be flagged. One burst a day gives REVIEW only, by design.
- Bursts made of ordinary words stay missed.

## 6. Frozen files of v9
Frozen on 2026-12-20, before the capture was read and before any lab traffic existed. v9 failed one of its four conditions in development (docs/v9_plan.md, section 8), so by section 1 both scores are information only. Targets and expectations stay as written. Its own configuration: new names scoring 0.5 or more, 10 minutes, at least 8 names, no limit of the source. The frozen files of v8, v7 and the main protocol are checked too.

Scoring of the own traffic, once, after the raw tables of v3, v5, v6, v7 and v8 are committed: `python -I scripts/run_isolated.py src.v9.own`. With `--check-only` it does not read the capture.

| File | git blob id |
|---|---|
| `src/v9/core.py` | `64f8e524c00134412d53db065d331d902bf22e84` |
| `src/v9/bench.py` | `348305b200402eb2c7c6beac308be5bef82413ee` |
| `src/v9/tables.py` | `686b462384509bc0f21518d42f3514d04c3fa704` |
| `src/v9/checks.py` | `3a7b24ef793aa31d63c3a81389bcfdd2d2036c35` |
| `src/v9/select.py` | `c1e567edfe55b486e5a7697deb10d703408c0324` |
| `src/v9/final.py` | `346b47a02e761dc06aef17ede4b0f9af4ed0b05f` |
| `src/v9/own.py` | `574737d26822efda845ad0cba66ba1948a897328` |
| `results/tables/v9_checks.csv` | `7bdf9df58c5e1bca5183c4268e329b2afbe54b68` |
| `results/tables/v9_selection.json` | `147c8eb33fd30d25d067b09ce7da737fb7947ba2` |
