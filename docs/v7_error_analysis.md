# What v3 and v6 miss, and why

Written on 2026-12-20, before the plan and the burst layer of v7. Development data only. v3 is refitted without the network that is judged and without the tool of the tunnel (its committed thresholds come back exactly); v6 uses its committed rule for each held-out network. Code: `src/v7/errors.py`. Every miss is a row of `results/tables/v7_errors_tunnels.csv`; shares are in `v7_errors_summary.csv`, SHAP values in `v7_errors_shap.csv`.

## 1. The result in one table
Tunnels caught (v3: at least one minute where 3 of 5 seeds alert), per held-out network:

| Tunnels | CIC: v3 / v6 | UFU: v3 / v6 | Tu: v3 / v6 | GraphTunnel: v3 / v6 |
|---|---|---|---|---|
| Recorded tools, full speed (237) | 80% / 5% | 99.6% / 3% | 100% / 3% | 99.6% / 7% |
| Same names, 1 per minute (SYNTHETIC timing) | 0% / 94% | 0% / 92% | 3% / 92% | 0% / 98% |
| **Same names, three 10-minute bursts, 10 per minute (SYNTHETIC timing)** | **0.4% / 0%** | 98% / 0% | **38% / 0%** | 99% / 10% |
| **Same names, three 10-minute bursts, 4 per minute (SYNTHETIC timing)** | **0% / 0%** | **0% / 0%** | **1% / 0%** | **0% / 9%** |
| **Bursts of ordinary words (SYNTHETIC)** | **0% / 0%** | **0% / 0%** | **1% / 0%** | **0% / 3%** |
| 16 fixed names, steady (SYNTHETIC) | 0% / 0% | 0% / 100% | 0% / 0% | 0% / 0% |

The two detectors cover each other well: fast tunnels go to v3, steady slow ones to v6. **What falls between them is the burst: some minutes of traffic, too slow for a 60-second window and too short for the persistence rule.**

## 2. Recorded tunnels missed by v3
48 of 237 without CIC in training, 1 without UFU, 0 without Tu, 1 with the final v3 on GraphTunnel. The rule needs both percentiles, names and volume, above about 99%.

| Tool | Missed | Reason |
|---|---|---|
| iodine (Korving-F, GraphTunnel, Tu) | 23, without CIC | Volume at its maximum. The name percentile stays at 0.971 to 0.973, just under the limit. SHAP: `bigram_llh` still points to a tunnel, but half as strongly as in the tunnels that are caught (3.9 against 8.0), and few digits (-2.6) point the other way |
| dns2tcp (Korving-F, Tu, GraphTunnel) | 16, without CIC | The same: `bigram_llh` 2.5 against 5.9. Two captures hold only about 110 names in one or two minutes |
| dnscat2 (UFU) | 4, without CIC | One name per second, exactly. Names look like a tunnel (0.996); the volume percentile stops at 0.969. 60 new names a minute is not rare enough |
| ozymandns (Tu, GraphTunnel) | 2, without CIC | Names such as `2541-61289.id-36207.down.sshdns`: readable words and separators. SHAP: `bigram_llh` -2.3 and `ci_special_ratio` -2.3 |
| dnsshell (Tu) | 1, without CIC | Names are plain numbers of about 10 digits; no letters, so the language features say little (0.775) |
| dnsshell (GraphTunnel, DNS-shell) | 1, without CIC **and with the final v3** | A number and `www`; 6 queries a minute, each asked twice. Both layers are low |
| tuns (GraphTunnel) | 1, without CIC and without UFU | Short names such as `r1.www` between the encoded ones pull the name score of the window down |

**Most of these misses are one problem, not seven:** without CIC, v3 trains on two networks, and its name limit lands where a quarter of the tunnels sit just below it. They have hundreds of new names per minute, so a layer that counts new names over a longer window can see them without reading the names.

## 3. Tunnels missed by v6
- **Recorded tunnels, 93 to 97% missed:** they were recorded for minutes. The rule needs 3 to 6 active hours. Nothing is wrong with the rule; v3 covers these.
- **Bursts, 90 to 100% missed:** one to three active hours. The count is often over the limit in those hours, but never for long enough.
- **16 repeated names:** the count can never pass the floor of 20 names. UFU catches them only because its rule also reads the information measure, which failed the length check in the other networks.
- **64 repeated names on Tu, 98% missed, and 28 to 33% of the names sent two or three times:** the held-out rule for Tu needs 6 of the last 12 hours, and the busy Tu clients push the limit up. This is why Tu has the lowest score of v6 on adversarial tunnels (49%).
- **dns2tcp at 1 per minute, 16 to 42% missed:** some recordings hold only about 110 names, which last less than two hours.

## 4. What this says about v7
1. The hole to close is 5 to 10 minutes wide. That is the layer to build.
2. **The count of new names (nobody asked for them in 24 h) is the natural feature.** In the Tu campus traffic, half of the 10-minute windows have none, and 99.5% have at most 12. A burst of 4 a minute has 40.
3. A name score is a useful second opinion, not a condition: ordinary words pass it by design.
4. The 16 repeated names will probably stay missed. They carry at most 4 bits per query, and to a counter they look like any service with 16 host names.
5. The bursts are my own construction. A gain on them shows that the hole is closed in principle, not that real attackers behave like this.
