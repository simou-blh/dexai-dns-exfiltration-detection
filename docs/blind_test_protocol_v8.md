# Amendment: detector v8 joins the own-traffic blind test and the Docker lab test

Written and committed on 2026-12-20, at the owner's request, **before any v8 code or result exists, while the own-traffic capture has not been read by anyone and before any lab traffic exists**. It is a separate file: `docs/blind_test_protocol_own.md` and `docs/blind_test_protocol_own_v7.md` stay as they are. Data, rules, frozen files, targets and expectations of v3, v5, v6 and v7 do not change.

## 1. What is added
- **Detector v8** (`docs/v8_plan.md`, written after this file) = v3 + v6 + a burst layer that counts names that look encoded. It is developed on CIC, UFU, Tu, GraphTunnel and Korving-F only. v7 stays failed and documented.
- **The development results of v8 are development results, not blind.** v8 exists because of what v7 got wrong on these same networks, so even its test on a held-out network flatters it. Only the two tests below are blind.
- v8 is scored whatever its development result is. If it does not beat v3 + v6 in development, v3 + v6 stay final and both scores are information only.
- v8 is frozen before either test: section 6 will list its files with their git blob ids, in a commit made before the scoring. It is not changed after any result.

## 2. Own-traffic test, scored once
- **Order:** the capture ends; v3, v5 and v6 are scored once and committed; then v7, once, committed; then v8, once, by its own command, and its raw table is committed before it is interpreted.
- Same recorded hours, baseline (first 24 recorded hours, not scored) and units as v6 and v7: one registered domain and one active hour with at least 5 queries in 24 h, or a window of v3 with at least 5 queries.
- **A false positive is a unit called MALICIOUS.** REVIEW is not an alert; its share is reported next to it and cannot turn a miss into a pass. Every query counts as benign; no alert is relabelled.
- Also reported, without a target: detection of the injected SYNTHETIC tunnels and word bursts of the v7 amendment (same seeds), and v3 + v6 on the same units.

## 3. Docker lab test, scored once
No lab traffic exists today. Its own protocol (tools, versions, schedule, number of runs) must be committed before the first run. This file fixes only what concerns v8:
- Containers on a closed network of the owner's PC, the owner's own test domain, invented data, nothing leaves the PC. The lab traffic is never used to train, choose or tune.
- **A burst tunnel** is one run of a real tunnel tool that sends for 5 to 10 minutes in a 24-hour period. **It is detected when at least one unit of its domain is MALICIOUS.** REVIEW does not count.
- The share is the mean over the tools, so that one tool with many runs does not decide. With fewer than 3 tools or fewer than 20 burst runs the result is called inconclusive, not a pass.
- Runs that fail to send data are counted and reported, and left out; that is decided from the log of the tool, before scoring.
- False positives on the benign lab traffic are reported without a target: it is generated, so it says little.

## 4. Targets, fixed now
- **Own traffic: under 1% of units called MALICIOUS by v8.**
- **Lab: at least 70% of the burst tunnels detected by v8.**

Both are reported as pass or fail, each on its own. v8 is called successful only if both pass.

## 5. Expectations, written now
- Own traffic: v8 can only add alerts to v3 + v6, so it is never below them. I expect the burst layer to add at most 0.3 points and the total to be 0.2 to 2%; a pass is about even. If v3 + v6 alone are above 1%, v8 fails with them.
- The source in this capture is one PC, so the limit "per source" is one limit, learned in 24 hours.
- Lab: 50 to 90%. Tools that encode data in long names at 10 or more names per minute should be found. A tool that sends under about 2 names per minute should be missed.
- **Bursts made of ordinary words stay missed**, because such names do not look encoded. v8 is not built for them.

## 6. Frozen files of v8
Frozen on 2026-12-20, before the capture was read and before any lab traffic existed. v8 did not beat v3 + v6 in development (docs/v8_plan.md, section 9), so by section 1 both scores are information only. Targets and expectations stay as written. Its own configuration: names scoring 0.999 or more, 10 minutes, above the 99% level of the source and at least 80 names. The frozen files of v7 (its amendment, section 5) and of the main protocol are checked too.

Scoring of the own traffic, once, after the raw tables of v3, v5, v6 and v7 are committed: `python -I scripts/run_isolated.py src.v8.own`. With `--check-only` it does not read the capture.

| File | git blob id |
|---|---|
| `src/v8/core.py` | `05538bf2aa555c137c548ce87ecbebb91ea15f79` |
| `src/v8/bench.py` | `455fba4970e323d3fce761c7aec0a2d913d66fb8` |
| `src/v8/encoded.py` | `7c1abb22b97cad0a864f5243d3c10d343918e10f` |
| `src/v8/checks.py` | `85c607c2a35a71fa95c42d4b06eb86d5d91fbb21` |
| `src/v8/select.py` | `f9e5cc40e6ff1a9a1cd53d84b499f782b5236a13` |
| `src/v8/final.py` | `fc6e4308b52d926072b8ac5b6646c2d17b3f511d` |
| `src/v8/own.py` | `5356ebd2ae852c2c93c2285e1209386c83f6f0da` |
| `results/tables/v8_checks.csv` | `852f2b7cda39bafb6f9b94114fb7f9c88b62e380` |
| `results/tables/v8_selection.json` | `4d4203b501459b133e3816befe3d708389928c3e` |
