# Plan of detector v8

**Outcome: v8 does not beat v3+v6, because of false positives on GraphTunnel. v3+v6 stays final.** Result in section 9; sections 1 to 8 are as committed before the tests.

Written on 2026-12-20, after the amendment ([blind_test_protocol_v8.md](blind_test_protocol_v8.md)) and **before any v8 code was run**. v3, v5, v6, v7, their results and protocols do not change; v8 is separate code in `src/v8/` that calls them. The own-traffic capture is not opened.

**Everything here is development, not blind.** The design answers the failure of v7 on these same four networks ([v7_plan.md](v7_plan.md), section 8).

## 1. Aim
v3 needs a busy minute, v6 needs hours. Tunnels that speak for 5 to 10 minutes fall between them: v3+v6 find 31% of the tool bursts and 1% of the word bursts in the last development test. v7 counted all new names and could not tell a burst from a wildcard test.

## 2. Data
Networks, units, baselines and the five sets of tunnels are those of v7 (four sets have SYNTHETIC timing or names). Korving-F has attacks only. Selection on the v7 development tunnels. **The outer tunnels are made again with new seeds** (61, 2041, 2042), because the result on the old ones led to this design; the 237 recorded tunnels are the same ones.

## 3. The burst layer
Per source, registered domain and window of 5 or 10 minutes with at least 5 queries:
- **Count:** the distinct names that look encoded. A name looks encoded when its v3 name score (mean of the five seeds, from models that saw neither the network nor the tool) is at or above a cutoff: 0.5, 0.9, 0.99 or 0.999.
- **Variant "new":** this count, but at most the number of names in the window that nobody asked for in 24 hours.
- A unit gets its highest window.
- **Limit of each source:** the 99% or 100% percentile of that source's own units in the baseline (first 24 hours). A source without a baseline has only the floor.
- **Global floor:** 8, 12, 16, 24, 40 or 80 names.
- **ALERT:** count at or above the floor and above the source's own limit. **REVIEW:** at or above the floor, but usual for this source.
- Domains on the whitelist of the other networks are never called, as in v6 and v7.

In all 4 x 2 x 2 x 2 x 6 = 192 candidates.

**Weak point, accepted:** a source that already tunnels in its baseline gets a high limit and hides itself. Then only the floor gives REVIEW.

## 4. The decision
**Additive.** MALICIOUS when v3, v6 or the burst layer says ALERT. REVIEW when one of them has a doubt. The burst layer can never lower another layer; a test checks this for every unit.

## 5. Checks, before the selection
The same as for v7, for every cutoff, length and variant: out if |Spearman rho| with the mean name length is 0.7 or more on the benign traffic of any site, if it tells two benign networks apart with an AUC of 0.9 or more, or if its direction differs between networks. No address, no clock time, no length. The source is only used to group the queries and to keep its own limit.

In v7 the name score per window failed, because it followed name length on UFU. This count comes from the same score, so it may fail too. Variants that fail leave the selection. **If all fail, the selection still runs, because this design was asked for, but v8 can then not be called better.**

## 6. Selection
For each held-out network, and in it for each held-out tool, on the other three networks, without the tunnels of that tool:
1. the burst layer may add at most 0.1% of the benign units as MALICIOUS in each of them (v3+v6 alone already pass 1% in some folds, so a limit on the total would leave no candidate);
2. then the highest mean detection over the five sets;
3. then fewest added false positives, then the higher floor.

If no candidate passes step 1: the fewest added false positives. Detection on a network is the mean over its sources, because each has its own limit. The table and the choice are committed before the outer test.

Known small leak, as in v7: inside the selection, the v3 models judged on CIC, UFU or Tu saw the network held out outside. It touches the choice among the candidates only.

## 7. Outer test
Once. Each network held out (CIC, UFU, Tu, GraphTunnel), with and without each tool. Raw counts are committed before they are read. **v8 beats v3+v6 only if all hold:**
1. in every held-out network v8 has under 1% false positives, or no more than v3+v6 where v3+v6 is at 1% or above itself;
2. mean detection over the five sets and four networks at least 2 points higher;
3. no set loses more than 5 points (an additive rule cannot lose any);
4. the feature passed the checks of section 5.

Otherwise v3+v6 stays final, and the report says so.

## 8. Expectations, written now
- Tool bursts: from about 30% to 50-80%. Recorded tunnels: up to 10 points more, mostly where CIC is held out.
- **Word bursts: no real change.** Ordinary words do not look encoded. This is the price of not alerting on counts alone.
- Slow tools and steady words: no change.
- False positives added: 0 to 0.1 points in CIC, UFU and Tu. GraphTunnel decides: its wildcard names are random, and a character model may call them encoded even when they are short. **v3+v6 alone already had 48 false alarms in 4,871 units there, and 49 is above 1%. So a single added alert on GraphTunnel fails condition 1.**
- I put the chance that all four conditions hold at one in four.

## 9. Result (development, not blind; outer test run once, raw results in commit d2fbb47)
**Checks:** 7 of 16 variants pass, all with windows of 10 minutes and all narrowly (worst length rho 0.68 to 0.70, limit 0.70). The 5-minute variants follow name length on GraphTunnel. 84 of 192 candidates were left.

**Selection:** whenever GraphTunnel is one of the three networks used to choose, **no candidate** stays within 0.1 points of added false positives. The fallback of section 6 then takes the strictest one: score 0.999, 10 minutes, floor 80. Only with GraphTunnel held out does a sensitive one pass: score 0.5, new names, floor 8.

| Network held out | False positives: v3+v6 | v8 | Detection: v3+v6 | v8 | Tool bursts: v3+v6 | v8 |
|---|---|---|---|---|---|---|
| CIC | 0.03% | 0.03% | 51% | 53% | 2% | 2% |
| UFU | 0.17% | 0.17% | 66% | 68% | 43% | 43% |
| Tu | 0.90% | 0.90% | 56% | 57% | 34% | 39% |
| GraphTunnel | 0.98% | **5.30%** | 66% | 76% | 52% | 98% |
| Mean | 0.52% | 1.60% | **60%** | **64%** | 33% | 45% |

Conditions of section 7: detection holds (+3.7 points), no set loses, the checks pass, **false positives fail**. So v8 does not beat v3+v6.

**Why, looked at afterwards; nothing was changed because of it:**
- The idea was that the names of a wildcard test are random but short and would not look encoded. In GraphTunnel they are long: 41 characters at the median, against 9 in its other traffic. The name model of v3 scores 87% of them at 0.5 or more and 39% at 0.999 or more.
- Of the 235 wildcard units, 231 hold at least 12 names over 0.5 within 10 minutes, and 125 hold 40 over 0.999. By name and by count they are the same thing as a burst tunnel.
- The limit per source cannot help there: the source of the wildcard test has no baseline in the data. The same is true for most scored units of UFU, where a source often starts after the first 24 hours; they only have the floor.
- With the strict choice, 80 encoded names in 10 minutes are needed. A burst of 4 per minute has 40 names. So the hole stays open in three of the four networks.
- **The method does separate bursts from the traffic of CIC, UFU and Tu:** the candidate with score 0.5, new names and floor 8 finds 96% of the tool bursts in development and adds at most 0.04 points of false positives there. This was read after the result and **leaves out the traffic that contradicts it**, so it is a lead, not a result.
- Bursts of ordinary words: 1%, unchanged, as expected.

**Expectations:** right that GraphTunnel decides, about word bursts, slow tools and steady words. Wrong about tool bursts (50 to 80% expected, 45% found) except on GraphTunnel.

**What it means for the two blind tests:** the frozen v8 is the strict one. I now expect it to add almost nothing to v3+v6 on the own traffic, and to miss the 70% target in the lab unless a tool sends well over 80 encoded names in 10 minutes. The targets and the written expectations of the amendment do not change.
