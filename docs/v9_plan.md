# Plan of detector v9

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
