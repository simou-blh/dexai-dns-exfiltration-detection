# Amendment: detector v10 joins the own-traffic blind test and the Docker lab test

Written and committed on 2026-12-20, at the owner's request, **before any v10 code, error analysis or result exists, while nobody has read the own-traffic capture and before any lab traffic exists**. It is a separate file: the protocols of v3 and v5 to v9 stay as they are, with their targets, expectations and frozen files. v7, v8 and v9 stay failed and documented.

## 1. What is added
- **Detector v10** (`docs/v10_plan.md`, written after this file and after the error analysis) = v3 + v6 + a layer that reads the *structure* of the names one source asks for in one domain and one window: equal label lengths, number of labels, alphabet, counters, shared beginnings and ends.
- **Additive:** what v3 or v6 calls MALICIOUS stays MALICIOUS. The new layer only adds MALICIOUS or REVIEW.
- It is developed on CIC, UFU, Tu, GraphTunnel and Korving-F only. **Its development results are development results, not blind:** it is the fourth attempt on these same networks. Only the two tests below are blind.
- v10 is frozen before either test (section 6) and scored once in each, whatever its development result. If it fails in development, its blind scores are information only and v3 + v6 stay final.

## 2. Targets in development, fixed now
Each network held out in turn, and the tool behind each tunnel held out too. All must hold:
1. **Alert FP under 1% of units on every held-out network** (CIC, UFU, Tu, GraphTunnel).
2. **dns2tcp, ozymandns and dnsshell: at least 80% detected, each.**
3. **Mean tunnel detection above that of v3 + v6** (60% in the last outer test; compared on the same tunnels).
4. The shortcut and leak checks hold for every feature used.

**What "detected" means in 2 and 3: MALICIOUS only.** In the results of v9, v3 + v6 already give MALICIOUS *or REVIEW* to 100% of the tunnels of these three tools, so a target of 80% "flagged" that counts REVIEW would pass with no work. The "about 50%" it should improve is the MALICIOUS share with CIC held out (dns2tcp 48%, dnsshell 50%, ozymandns 44%; over the four networks 71%, 69% and 76%). The share with REVIEW is reported next to it.
- A tool's figure: the mean of its three sets (recorded, slow, bursts; the last two have SYNTHETIC timing), then the mean of the four held-out networks. The figure of each network is reported too, and the worst one is named.
- Mean tunnel detection: the mean of the five sets of v7 to v9, then of the four networks.
- **v6 on the adversarial tunnels of Tu** (SYNTHETIC, 49%) is also an aim, without a pass mark, because none was given. It is reported whatever it is.

## 3. Own-traffic test, scored once
- **Order:** v3, v5 and v6; then v7, v8, v9; then v10, each once, by its own command, with the raw tables committed before the next one and before the interpretation.
- Recorded hours, baseline, units and REVIEW per day are those of the v9 amendment. A false positive is a unit called MALICIOUS. Every query counts as benign. No alert is relabelled.
- **Target: under 1% of units MALICIOUS.** Reported without a target: REVIEW per day next to that of v3 + v6, and the injected SYNTHETIC tunnels of the v7 amendment (same seeds).

## 4. Docker lab test, scored once
The lab does not exist yet and needs its own protocol, committed before its first run. The rules of section 3 of the v8 amendment hold. **Targets:** each of dns2tcp, ozymandns and dnsshell that the lab runs at least 80% MALICIOUS, and the mean over the tools above that of v3 + v6 on the same runs. A tool the lab cannot run is named, and its target counts as not tested, never as passed.

## 5. Expectations, written now
- False positives on own traffic: 0.2 to 2%, about even, nearly all from v3 and v6.
- **GraphTunnel is where v10 is most likely to fail:** v3 + v6 have 48 false alarms in 4,871 units, and a 49th breaks 1%. Its wildcard test uses random names that look like an encoding.
- Ordinary words have no chunks, alphabet or counter, so word tunnels and the adversarial tunnels of Tu should gain little or nothing.
- Chance that all four development targets hold: one in five.

## 6. Frozen files of v10
Frozen on 2026-12-20, before the capture was read and before any lab traffic existed. v10 failed two of its conditions in development (docs/v10_plan.md, section 8), so by section 1 its blind scores are information only. Targets and expectations stay as written. **The final layer can never alert (highest score 0.575, limit 0.578), so its decisions are those of v3 + v6.** The frozen files of v9, v8, v7 and the main protocol are checked too.

Scoring of the own traffic, once, after the raw tables of v3, v5 to v9 are committed: `python -I scripts/run_isolated.py src.v10.own`. With `--check-only` it does not read the capture.

| File | git blob id |
|---|---|
| `src/v10/core.py` | `18971b538f6efbc1fc3d05a66dcc7d160e0a0f2b` |
| `src/v10/bench.py` | `3432dae4525ff094f263ab9df061db1328845715` |
| `src/v10/tables.py` | `fc24f24307d7817683619fae0acab180a41cb881` |
| `src/v10/checks.py` | `64babcc0dd86e670a16b4f12476d7ec51ebdb4f8` |
| `src/v10/select.py` | `2e01c18b3b3c2ae08af48ca24679c4b2056acceb` |
| `src/v10/final.py` | `0e0e8c7eeba9d8f7b6b91e7a21492b3be47a9bbf` |
| `src/v10/own.py` | `98f8031cc5580d3bbbbabc1d995c7fd4421b11fa` |
| `results/tables/v10_checks.csv` | `3decacb1414c4e89810e4f2d7db51bd6e48bcd6e` |
| `results/tables/v10_selection.json` | `8db161b540830b29eb195e1b2aa59365a0ed987d` |
| `results/tables/v10_final_reference.json` | `8e62c0cb1363a47c0309847ac1bf66189fedde57` |
