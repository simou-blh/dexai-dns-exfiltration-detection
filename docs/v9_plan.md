# Plan of detector v9

**Outcome: v9 fails one of its four conditions, the REVIEW limit on GraphTunnel, which v3+v6 alone already break. By the rule fixed here, v3+v6 stays final.** The other three conditions hold. Result in section 8; sections 1 to 7 are as committed before the tests.

Written on 2026-12-20, after the amendment ([blind_test_protocol_v9.md](blind_test_protocol_v9.md)) and **before any v9 code was run**. v3, v5, v6, v7, v8, their results and protocols do not change; v9 is separate code in `src/v9/` that calls them. The own-traffic capture is not opened.

**Everything here is development, not blind.** The design answers the failures of v7 and v8 on these same networks.

## 1. Idea
v8 could not tell the wildcard test of GraphTunnel from a burst tunnel by name or count. v9 does not try: one burst is a question for a person (REVIEW), and only repetition makes it an alert.

## 2. The rule
- **Count:** that of v8, distinct encoded names per source, registered domain and window of 10 minutes. Only the 7 variants that passed the v8 checks (`results/tables/v8_checks.csv`).
- **Burst window:** the count reaches the floor (8, 12, 16, 24, 40 or 80) and, in half of the candidates, also lies above the 99% level of the source's own baseline. Candidates: 7 x 6 x 2 = 84.
- **Burst:** burst windows of one source and domain with less than 30 quiet minutes between them are one burst. This is fixed, not chosen: a window border or a short pause must not make two bursts out of one.
- **First burst:** REVIEW. **A burst that begins at most 24 hours after the end of the one before:** MALICIOUS, from its first window on. Nothing looks into the future, so the units of the first burst stay REVIEW.
- **Additive:** v3 and v6 keep their decisions; the layer can only raise them. Their own doubts stay REVIEW. Whitelisted domains are never called by this layer.

**Weak points, accepted:** a tunnel with one burst a day, or a new domain for each burst, only ever gives REVIEW. Software that fetches encoded names twice a day from one domain becomes MALICIOUS.

## 3. Data and what is measured
Networks, units and tunnels as in v8; the outer tunnels are made again with new seeds (71, 2051, 2052). The recorded tunnels are the same ones.
- **Alert FP:** share of scored benign units MALICIOUS.
- **REVIEW per day:** benign units in REVIEW per source and 24 active hours (an hour with at least one unit). The own capture has one source, so this is the figure that compares with the target of 5. The total per network is also given.
- **Detection**, split into MALICIOUS and REVIEW, on the five sets. The tool bursts come three times a day, which favours the rule, so a sixth figure is added: **one tool burst**, the same tunnels judged at their first burst only.

## 4. Checks, before the selection
The new quantity is the number of bursts in 24 hours per unit. Every candidate must pass the checks of v7 on it: |Spearman rho| with mean name length under 0.7 on every site, AUC between two networks under 0.9, same direction everywhere. No address, no clock time, no length.

## 5. Selection
For each held-out network, and in it each held-out tool, on the other three networks:
1. at most 0.1 points of added alert FP in each of them;
2. under 5 REVIEW per source and day in each of them. A network where no candidate that passes step 1 can meet this (v3+v6 alone may already exceed it) is left out of this step and named;
3. then the highest mean share flagged (MALICIOUS or REVIEW) over the six sets; then the highest mean MALICIOUS; then fewest REVIEW; then the higher floor.

If nothing passes step 1 or 2: the fewest added false positives. Choice and table are committed before the outer test.

## 6. Outer test
Once, each network held out, with and without each tool. Raw counts committed before they are read. **v9 succeeds in development only if all hold:**
1. alert FP under 1% in every held-out network, or no more than v3+v6 where v3+v6 is at 1% or above itself;
2. REVIEW under 5 per source and day in every held-out network;
3. at least 80% of the tool bursts flagged, and at least 80% at their first burst alone (mean of the networks);
4. the checks of section 4 passed.

Otherwise v9 fails, v3+v6 stays final, and the report says so. Word bursts are reported apart and are not expected to be found.

## 7. Expectations, written now
- Alert FP: CIC, UFU and Tu nearly as v3+v6. **GraphTunnel decides again:** v3+v6 has 48 false alarms in 4,871 units, 49 would fail. Wildcard domains asked once become REVIEW; any that is asked in two bursts becomes an alert. I expect a few.
- **REVIEW on GraphTunnel: far above 5 per day.** About 230 wildcard units move there, and v6 alone already has over 200. So I expect condition 2 to fail there.
- Tool bursts: over 80% flagged, mostly MALICIOUS because they repeat. First burst alone: 70 to 95%, nearly all REVIEW.
- Word bursts, slow tools, steady words: no change.
- Chance that all four hold: one in ten. The useful question is what abstention buys on the three other networks, and at what price in REVIEW.

## 8. Result (development, not blind; outer test run once, raw results in commit d202693)
**Checks:** 80 of 96 candidates pass, with a wide margin (worst length rho 0.42, worst place AUC 0.52). The plan said 84 candidates; with both settings of "new" there are 8 variants of 10 minutes, 96 candidates, and 12 of them had failed in v8.

**Selection:** a sensitive setting passes in every fold: score 0.5, 10 minutes, floor 8, no limit of the source (new names only, except with UFU held out). On GraphTunnel no candidate can meet the REVIEW limit, so it was left out of that step, as planned.

| Network held out | Alert FP: v3+v6 | v9 | REVIEW per source and day: v3+v6 | v9 | Tool bursts MALICIOUS: v3+v6 | v9 | Tool bursts REVIEW: v3+v6 | v9 |
|---|---|---|---|---|---|---|---|---|
| CIC | 0.03% | 0.03% | 2.8 | 2.8 | 2% | 85% | 98% | 15% |
| UFU | 0.17% | 0.17% | 3.4 | 3.4 | 43% | 89% | 57% | 11% |
| Tu | 0.90% | 0.92% | 2.4 | 2.4 | 36% | 91% | 64% | 9% |
| GraphTunnel | 0.99% | 0.99% | **584** | **587** | 55% | 92% | 45% | 9% |
| Mean | 0.52% | 0.53% | | | 34% | **89%** | 66% | 11% |

Tool bursts have SYNTHETIC timing, three bursts a day. The parts may miss 100% by rounding.

| Mean of the four networks | MALICIOUS: v3+v6 | v9 | REVIEW: v3+v6 | v9 |
|---|---|---|---|---|
| Recorded tools | 90% | 90% | 10% | 10% |
| Slow tools | 98% | 98% | 2% | 2% |
| Tool bursts, three a day | 34% | **89%** | 66% | 11% |
| First tool burst alone | 29% | 29% | 56% | **69%** |
| Words, steady | 77% | 77% | 2% | 2% |
| Word bursts | 1% | 1% | 70% | 70% |
| Five sets (without the first burst alone) | 60% | **71%** | 30% | 19% |

**Conditions of section 6:** alert FP holds (worst 0.99%), bursts flagged holds (100% with three bursts, 98% at the first), checks hold, **REVIEW fails** (587 per source and day on GraphTunnel, limit 5). So v9 fails.

**Why, and what the numbers hide; nothing was changed because of it:**
- **The REVIEW failure is not new.** v6 alone already gives REVIEW to 228 of the 235 wildcard units, in two hours. v9 adds one. The rate per day is stretched from 9 recorded hours, so read it as "a wildcard test floods the reviewer".
- **The low FP on GraphTunnel is partly luck.** The wildcard test ran once, for two hours, over 234 domains, so nearly every domain had one burst. **If the same test ran again within 24 hours, 232 units would become MALICIOUS, roughly 5% of that network.** v9 tolerates a wildcard test once, not twice.
- The margin there is also thin: 48 false alarms in 4,871 units; a 49th breaks 1%.
- **v3+v6 already flagged most bursts as REVIEW.** The share flagged over the five sets is 90% before and after. What v9 changes is mostly the answer: bursts that repeat move from REVIEW to MALICIOUS. At the first burst alone, the share flagged rises from 86% to 98%.
- Added false alarms: 3 units on Tu, none elsewhere. Tu with some tools left out is at 1.04% (v3+v6: 1.03%).
- Word bursts are flagged (71%) by the doubts of v6, not by v9, and never become alerts.

**Expectations:** right about CIC, UFU, Tu, the REVIEW on GraphTunnel and the first burst. Wrong about new alerts on GraphTunnel (a few expected, none came) and about the chance of a useful result: three of four conditions hold.

**What it means:** this is the first of the three burst layers that closes a good part of the hole without more false alarms in development. It is not adopted, because the condition was fixed before. The blind tests decide whether it is worth more.
