# Plan of detector v8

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
