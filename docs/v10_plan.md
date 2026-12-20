# Plan of detector v10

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

## 8. Result
Not run yet.
