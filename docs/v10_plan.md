# Plan of detector v10

**Outcome: v10 fails. False positives on GraphTunnel rise to 3.63% (limit 1%), and ozymandns reaches 76% (target 80%). v3+v6 stays final.** The final layer, fitted on all four networks, can never alert, so the frozen v10 decides exactly like v3+v6. Result in section 8; sections 1 to 7 are as committed before the tests.

Written on 2026-12-20, after the amendment ([blind_test_protocol_v10.md](blind_test_protocol_v10.md)) and the error analysis ([v10_error_analysis.md](v10_error_analysis.md)), and **before any detector code of v10 was run**. v3, v5 to v9, their results and protocols do not change; v10 is separate code in `src/v10/`. The own-traffic capture is not opened.

**Everything here is development, not blind.** It is the fourth attempt on the same four networks, and I had looked at their benign windows before writing this.

## 1. Idea
A tunnel tool builds all its names the same way. v3 judges one name at a time and misses that. v10 adds a layer that judges the *set* of names one source asks for in one domain within 10 minutes.

## 2. Features
Per source, registered domain and window of 10 minutes with at least 8 different names. Names are whole, without the registered domain, in the order in which the window first saw them; at most the first 200. Each feature lies between 0 and 1, and higher is meant to be more tunnel-like:

| Feature | Meaning |
|---|---|
| `length_same` | share of names whose longest label is within 1 character of the most common size |
| `labels_same` | share of names with the most common number of labels |
| `shape_same` | share of names with the most common template (every run of digits is one symbol, every other run one symbol, separators kept) |
| `alphabet` | fit of the longest labels, pooled, to digits, hex, base32 or base64 in lower case: share of characters inside, times the evenness of their use; the best of the four |
| `counter` | number at the same place of consecutive names: how often it goes up minus how often it goes down, in absolute value; the best place |
| `shared` | characters that consecutive names share at the beginning and the end, as a share of the shorter one |
| `log_new` | logarithm of the number of names nobody asked for in the 24 hours before (scaled; the count that passed the checks of v7) |
| `encoded` | share of names with a v3 name score of 0.5 or more: the small character model, always one that saw neither the network nor the tool |

Never a feature: length itself, query type, addresses, clock time, suffix, network.

## 3. Checks, before the selection
On benign windows, as in v7: a feature is **out** when |Spearman rho| with the mean name length reaches 0.7 on a site, or when it tells two networks apart (AUC 0.9 or more; only networks with at least 30 such windows, so not CIC), or when the recorded tunnels are not above benign windows in any network. The last rule is looser than in v7, where one network in the wrong direction was enough: a counter exists in some tools only. To balance that, the model may only ever raise its score when a feature rises.

## 4. The layer
- **Model:** logistic regression, or boosted trees with a rising constraint on every feature. Features with a negative weight in the regression are removed and it is fitted again. Trained on windows of recorded tools and tool bursts (equal weight per tool) and on benign windows (equal weight per network). Word tunnels never train anything.
- **Limits:** every training network is scored by a model that did not see it. ALERT: the score that at most a share *a* of the scored units of every training network passes. REVIEW: the same with 0.5%.
- **Candidates (24):** features {structure only, with `encoded`} x model {regression, trees} x *a* {0, 0.02%, 0.05%} x at least {8, 16} names.
- **Additive:** the layer only raises v3 + v6. Whitelisted domains of the training networks are never called.

## 5. Selection
For each held-out network and each held-out tool, on the other three networks, each scored by a model without it:
1. at most 0.1 points of added alert FP in each, and alert FP under 1% wherever v3 + v6 is under 1%;
2. then the highest mean MALICIOUS share over the five sets; then the fewest added false positives; then structure only; then regression.

If nothing passes step 1: the fewest added false positives. The choice is committed before the outer test.

## 6. Outer test
Once, on new SYNTHETIC timings and seeds (81, 2061, 2062), each network held out, with and without each tool. Raw counts are committed before they are read. The four conditions are those of section 2 of the amendment. If one fails, v10 fails and v3 + v6 stays final.

A tunnel is always judged by models without its own tool. Tools v3 never saw (dnspot, tcp-over-dns, tuns) never train the layer.

## 7. Expectations, written now
- **dns2tcp** and **ozymandns** over 80%: likely. Bursts are nearly the whole gap, and both tools are regular.
- **dnsshell** over 80%: about even. Bare numbers look like block-list lookups, and there are 3 recordings.
- **False positives:** CIC and UFU unchanged. Tu: some added, 15 units are allowed before 1%. **GraphTunnel: no unit is allowed.** It depends on whether a model that never saw a wildcard test still leaves it alone. I think failure is a little more likely than success.
- Word tunnels and the adversarial tunnels of Tu: no change. They have no chunks, alphabet or counter.
- All four conditions: one in four.

## 8. Result (development, not blind; outer test run once, raw results in commit 7bbeb92)
**Checks: only 2 of 8 features pass**, `labels_same` and `encoded`. The features made for the three tools are out:

| Feature | Result | Why |
|---|---|---|
| `length_same`, `alphabet`, `shared` | out | follow name length on UFU (rho 0.79, 0.84, 0.88); `shared` is also lower for tunnels than for benign windows |
| `shape_same`, `counter`, `log_new` | out | tell two networks apart (AUC 0.94, 0.92, 0.96) |
| `labels_same` | passes | rho 0.39, place AUC 0.52; but hardly higher for recorded tunnels (AUC 0.59 to 0.70), and lower for bursts in three networks |
| `encoded` | passes | rho 0.43, place AUC 0.87 |

The limits were fixed before and were not loosened.

**Selection:** every fold chose `labels_same` alone, with the regression. So the layer tested is "at least 8 (or 16) names in 10 minutes, nearly all with the same number of labels". That is hardly a structure detector.

**Outer test.** MALICIOUS only, as fixed in the amendment. Tools: mean of recorded, slow and burst tunnels, always judged without the tool; slow and burst tunnels have SYNTHETIC timing.

| Network held out | Alert FP: v3+v6 | v10 | Mean detection: v3+v6 | v10 | dns2tcp: v3+v6 | v10 | ozymandns: v3+v6 | v10 | dnsshell: v3+v6 | v10 |
|---|---|---|---|---|---|---|---|---|---|---|
| CIC | 0.03% | 0.10% | 51% | 83% | 48% | 76% | 44% | 44% | 50% | 94% |
| UFU | 0.17% | 0.17% | 66% | 66% | 76% | 76% | 83% | 83% | 78% | 78% |
| Tu | 0.90% | 0.90% | 56% | 56% | 76% | 76% | 83% | 83% | 94% | 94% |
| GraphTunnel | 0.99% | **3.63%** | 66% | 80% | 82% | 93% | 89% | 94% | 67% | 67% |
| Mean | 0.52% | 1.20% | 60% | 71% | 71% | **80.5%** | 75% | **76.4%** | 72% | **83.3%** |

| Tool (mean of the four networks) | v3+v6 | v10 |
|---|---|---|
| dns2tcp | 71% | 80% |
| ozymandns | 75% | 76% |
| dnsshell | 72% | 83% |
| iodine | 75% | 75% |
| dnscat2 | 74% | 81% |
| DNSExfiltrator | 76% | 84% |
| cobaltstrike | 73% | 81% |
| det | 75% | 83% |
| dnspot | 79% | 92% |
| tcp-over-dns | 79% | 83% |
| tuns | 58% | 67% |

With REVIEW counted, v3+v6 and v10 both flag 99 to 100% of every tool.

**Conditions:** false positives **fail**; ozymandns **fails** (76.4%); dns2tcp (80.5%) and dnsshell (83.3%) hold; mean detection holds (71% against 60%); checks hold. So v10 fails and v3+v6 stays final.

**What the numbers hide:**
- **The gain and the false alarms come from the same loose limit.** The layer only fires with CIC or GraphTunnel held out. On UFU and Tu it changes nothing at all, because the limit lies above the highest possible score. The dns2tcp target is passed only because of those two networks.
- **All 129 added false alarms on GraphTunnel are domains of the wildcard test.** Its random names all have the same number of labels.
- **It does not recognise encodings.** It also calls 77% (CIC) and 65% (GraphTunnel) of the bursts of ordinary words MALICIOUS, because those have equal label counts too.
- **Whether the layer fires is close to an accident of my design.** In Tu and GraphTunnel, benign windows often reach the highest value of the only feature. The limits come from models fitted on fewer networks, and their raw scores are compared with those of the layer as if they had one scale. They do not: with CIC held out the top score is 0.5475 and the limit 0.5391, so it fires; with Tu held out 0.5781 and 0.5800, so it does not. v3 avoids this by using percentiles; v10 should have.
- **The final layer is silent.** Fitted on all four networks, its highest possible score is 0.575 and its limit, set by Tu, is 0.578. On recorded Tu traffic it gives the same counts as v3+v6. In the blind tests v10 can only repeat the result of v3+v6.
- dnsshell and ozymandns have 3 recordings each. The dnsshell gain comes from one network.
- **The adversarial tunnels of Tu did not improve:** 49% before and after. Only the 16 repeated names with CIC held out moved (0% to 33%).

**Was the idea or the checks to blame? (information only, development tunnels, after the verdict; `src/v10/diagnostic.py`.)** With all 8 features the best candidate keeps GraphTunnel at 0.99%, with mean detection 62% against 60%, dns2tcp 71% (no gain), ozymandns 85% and dnsshell 78%. So the checks did not hide a success of this design. The scale problem above applies here too, so this is not proof that name structure can never help.

**Expectations:** right that GraphTunnel would decide, and that word tunnels on Tu would not move. Wrong about ozymandns (I called over 80% likely). I did not expect the checks to remove six features, or the final layer to be silent.

**Changed during the work, before any result was seen:** a name without a known suffix that ends in "-" lost two characters (fixed, features rebuilt); CIC has no window with 16 names, so a limit that cannot be measured now silences the layer. An independent recount of the structure features agreed on all 2,390 sampled windows.
