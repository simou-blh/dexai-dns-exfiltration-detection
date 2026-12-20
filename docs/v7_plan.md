# Plan of detector v7

**Outcome: v7 does not beat v3+v6. v3+v6 stays final.** Results in section 8; sections 1 to 7 are as committed before the tests.

Written on 2026-12-20, after the error analysis ([v7_error_analysis.md](v7_error_analysis.md)) and **before the burst layer was run on anything**. The owner asked for it in writing and was away while it was built, so every choice is fixed here first. v3, v5 and v6 and their protocol do not change; v7 is separate code in `src/v7/` that calls them.

## 1. Data
Benign: CIC, UFU, Tu (two sites), GraphTunnel, with the units, baselines and scored hours of v6. Tunnels: 237 recorded ones (CIC, UFU, Tu, Korving-F, GraphTunnel), first 24 hours of each. SYNTHETIC timing or names, always reported apart:
- slow tools: the recorded names at 1 per minute and 1 per 10 minutes, with ordinary look-ups (as in v6);
- tool bursts: the recorded names in three bursts of 10 minutes a day, 4 or 10 per minute;
- words, steady: the adversarial tunnels of v6;
- word bursts: new names of ordinary words, bursts of 5 or 10 minutes, 2, 4 or 10 per minute, once or three times a day.

Seeds: development 42, 2029, 2031; outer test 47, 2033, 2032. Korving-F has attacks only. Bubnov has names without times, so it cannot enter a layer that counts per minute; it is not used. The own-traffic capture is not opened.

## 2. New features and the checks they must pass
Per source, registered domain and window of 5 or 10 minutes with at least 5 queries:
- `log_new`: names nobody in the network asked for in the 24 h before; `new_ratio`: their share of the queries;
- `name_layer`: the name score of v3, from models that saw neither the network nor the tool;
- `rhythm`: how regular the time between look-ups is (beaconing), in the window and over 6 hours;
- record types: share of TXT, NULL, CNAME, MX and SRV, and of everything except A, AAAA, PTR and HTTPS;
- size of the answers.

**Shortcut check:** out if |Spearman rho| with the mean name length is 0.7 or more on the benign traffic of any site. **Leak check:** out if it tells two benign networks apart with an AUC of 0.9 or more (it would know the place, not the attack), or if tunnels score higher in one network and lower in another. A feature that is missing in a network or in the capture log cannot be in v7. CIC has no record types and the own-traffic log has neither types nor sizes, so **those two are measured, not used**. No address, no clock time, no name length.

**Result of the checks (2026-12-20, before the selection; `results/tables/v7_checks.csv`, code `src/v7/checks.py`):**

| Feature | Worst length rho | Worst place AUC | Result |
|---|---|---|---|
| `log_new`, 5 min | 0.67 | 0.89 | passes, narrowly |
| `log_new`, 10 min | 0.61 | 0.93 | out: tells networks apart |
| `new_ratio`, 5 and 10 min | 0.62 | 0.96 | out: tells networks apart |
| `name_layer`, 5 and 10 min | 0.99 | 0.91 | out: follows name length on UFU, which has few domains |
| `rhythm`, 5 min | 0.76 | 0.67 | out: follows name length |
| `rhythm`, 10 min | 0.40 | 0.67 | passes; no use without a 10-minute count |
| `rhythm`, 6 h | 0.37 | 0.79 | passes |
| Record types, answer size | 0.43 | 0.51 | pass, but missing in CIC and in the own log |

So the burst layer has windows of 5 minutes, reads no names, and has two scores: the count, or a regression of the count and the 6-hour rhythm. **36 candidates are left of the 108.** The share of unusual record types is the strongest single feature (AUC 0.95 against every benign network that has types), because these benign networks ask almost only for A, AAAA, PTR and HTTPS. A network with mail servers would not look like that. `rhythm` is partly circular on tunnels with SYNTHETIC timing, whose jitter is my choice; on recorded tunnels its AUC is 0.85 to 0.98.

A first run of these checks was thrown away: names shared by two development tunnels were counted as already seen. Every tunnel now stands alone; the benign numbers did not change.

## 3. The burst layer
One score per window, highest window per unit. Three candidates: the count of new names; the lower of two percentiles (name layer, count), as in v3; a logistic regression on the features that pass. It learns from recorded tunnels and tool bursts, never from word tunnels. Domains on the whitelist of the other networks are never called.

**Limits by conformal calibration, on validation traffic only:** the p-value of a unit is the share of benign units of a training network that score at least as high, the worst network counting. Each training network is scored by name models that did not see it. ALERT when p is at most alpha (0.1, 0.2 or 0.5%), WEAK when at most 1%. Optionally the score must also pass the 99.5% level of the site's own baseline. The guarantee holds for traffic like the validation traffic; a new network is not exactly that, so the outer test is what counts.

## 4. The decision
Each layer says NO, WEAK or ALERT, and whether it could look at the unit at all: v3 needs a minute with 5 queries; v6 needs as many active hours as its rule; the burst layer needs a window with 5 queries. Three candidate rules:
1. any ALERT is MALICIOUS;
2. an ALERT becomes REVIEW when every other layer that could look says NO;
3. an ALERT becomes REVIEW when any layer that could look says NO.

WEAK alone is REVIEW. v3 alerts with 3 of 5 seeds, WEAK with 1 or 2. Candidates in total: 2 lengths x 3 scores x 2 (local level) x 3 alphas x 3 rules = 108, of which 36 remain after the checks (1 length, 2 scores).

## 5. Selection
For each held-out network, and in it for each held-out tool: candidates are judged on the other three networks, the tunnels of that tool left out. First, under 0.8% of benign units MALICIOUS in every one of them; then the highest mean detection over the five sets; then fewest false positives. The table and the choice are committed before the outer test.

Known small leaks, accepted: when v3 is judged inside the selection on CIC, UFU or Tu, its models saw the network held out outside, because v3 cannot be trained on one network; this touches only the choice among the candidates, no limit.

## 6. Outer test
Once, with new seeds: every network held out, with and without each tool. Raw counts are committed before they are read. Also reported: v3, v6, v3+v6 (either one alerts), the burst layer alone, and all three with rule 1.

**v7 beats v3+v6 only if all three hold:**
1. in every held-out network v7 has under 1% false positives, or no more than v3+v6 where v3+v6 is above 1% itself;
2. its mean detection over the five sets and four networks is at least 2 points higher;
3. no set loses more than 5 points in the mean of the networks.

Otherwise v3+v6 stays final and the report says so. Only MALICIOUS counts as detection.

## 7. Expectations, written now
- v3+v6: 0.3 to 3% false positives; worst on Tu.
- Word and tool bursts: from under 30% to 50-80%. Bursts of 2 per minute mostly missed.
- Recorded tools without CIC: from 80% to over 95%, because the count does not read names.
- Words, steady: no real change. 16 fixed names: still missed outside UFU.
- Rule 3 is too strict: slow tunnels that only v6 can see would become REVIEW.
- **False positives are the risk.** v7 adds a layer to two detectors that are already near 1% on Tu. I put the chance that all three conditions hold at about one in two.
- Rhythm passes the checks but adds little. Record types separate tools well, but iodine and dnscat2 can use A or CNAME, and benign networks differ in them.

## 8. Result (outer test run once, raw results in commit 8723211)
Mean of the four held-out networks, with the tool of each tunnel held out too:

| | False positives, worst network | Recorded tools | Slow tools | Tool bursts | Words, steady | Word bursts | Mean |
|---|---|---|---|---|---|---|---|
| v3+v6 | 0.98% | 90% | 98% | 31% | 77% | 1% | **60%** |
| **v7** | **1.36%** | 79% | 67% | 17% | 57% | 6% | **45%** |
| Burst layer alone | 5.01% | 65% | 13% | 25% | 6% | 25% | 27% |
| v3+v6+burst, any alert | 5.52% | 100% | 98% | 44% | 79% | 25% | 69% |

All three conditions of section 6 fail: 1.36% false positives on GraphTunnel, 14 points less detection, and four of five sets lose more than 5 points.

**Why, looked at afterwards; nothing was changed because of it:**
- GraphTunnel holds 235 benign units of a wildcard test: many made-up names under many domains. 227 of them have 40 or more new names in 5 minutes, like a burst tunnel. They are 4.7% of that network, so a limit that keeps false positives under 1% there must lie above nearly all of them: 1,009 new names in 5 minutes at 0.5%, 6,427 at 0.1%. In CIC, UFU and Tu, 0 to 6 are already rare.
- So the burst layer is blind where GraphTunnel sets the limit, and alerts on the wildcard traffic where it does not (5.01%).
- A blind layer still says NO. The rule of disagreement then turned true alerts of v6 into REVIEW: steady tunnels at 1 name per minute fell from 92-94% to 5% in three networks.
- Of the 36 candidates, none under 1% false positives beats v3+v6 on the development tunnels; those that do have about 5%.

**Expectations:** right about the risk, about rule 3, and about rhythm. Wrong about bursts (50-80% expected, 6 to 17% found), about recorded tools (over 95% expected, 79% found) and about steady words (no change expected, 20 points lost).

**What I take from it:** a wildcard test and a burst of made-up names are the same thing to a counter. Telling them apart needs something else: record types (AUC 0.95 here, missing in CIC and in the own log) or who owns the domain. That would be a new detector with a new plan. It is not done here.
