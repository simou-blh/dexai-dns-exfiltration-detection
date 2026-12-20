# What v3 + v6 miss in dns2tcp, ozymandns and dnsshell, and why

Written on 2026-12-20, after the amendment ([blind_test_protocol_v10.md](blind_test_protocol_v10.md)) and before the plan of v10. Development data only; nothing was fitted or chosen. v3 is judged without the held-out network and without the tool of the tunnel, v6 with its committed rule. Code: `src/v10/errors.py`. Every share is in `results/tables/v10_errors_tunnels.csv`.

## 1. Where the misses are
A tunnel is missed when neither v3 nor v6 calls it MALICIOUS. Missed of all, per held-out network:

| Tool | Tunnels | CIC | UFU | Tu | GraphTunnel |
|---|---|---|---|---|---|
| dns2tcp | recorded, full speed | 15 of 38 | 0 of 38 | 0 of 38 | 0 of 38 |
| dns2tcp | bursts of 10 per minute (SYNTHETIC timing) | 38 of 38 | 0 of 38 | 0 of 38 | 0 of 38 |
| dns2tcp | bursts of 4 per minute (SYNTHETIC timing) | 38 of 38 | 38 of 38 | 38 of 38 | 35 of 38 |
| dns2tcp | 1 per minute (SYNTHETIC timing) | 13 of 38 | 16 of 38 | 16 of 38 | 6 of 38 |
| dns2tcp | 1 per 10 minutes (SYNTHETIC timing) | 0 of 38 | 0 of 38 | 0 of 38 | 0 of 38 |
| ozymandns | recorded, full speed | 2 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |
| ozymandns | bursts of 10 per minute (SYNTHETIC timing) | 3 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |
| ozymandns | bursts of 4 per minute (SYNTHETIC timing) | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 |
| ozymandns | 1 per minute (SYNTHETIC timing) | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |
| ozymandns | 1 per 10 minutes (SYNTHETIC timing) | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |
| dnsshell | recorded, full speed | 2 of 3 | 0 of 3 | 0 of 3 | 1 of 3 |
| dnsshell | bursts of 10 per minute (SYNTHETIC timing) | 2 of 3 | 1 of 3 | 1 of 3 | 1 of 3 |
| dnsshell | bursts of 4 per minute (SYNTHETIC timing) | 3 of 3 | 3 of 3 | 0 of 3 | 3 of 3 |
| dnsshell | 1 per minute (SYNTHETIC timing) | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |
| dnsshell | 1 per 10 minutes (SYNTHETIC timing) | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |

**There are only 3 recordings each of ozymandns and dnsshell.** One tunnel more or less moves their figures by a third, so a target of 80% on them is a weak test either way.

Three causes, in order of size:
1. **Bursts.** Too slow for the 60-second window of v3 (its volume percentile stays at 0.64 to 0.93), too short for the persistence rule of v6. At 4 per minute nearly everything is missed, in every network.
2. **CIC held out.** v3 then trains on two networks and its name limit moves up. 14 of the 15 recorded dns2tcp tunnels that are missed, and both of ozymandns, have the highest possible volume and a name percentile of about 0.97, just under the limit.
3. **Short recordings of dns2tcp** (about 110 names) played at 1 per minute end before v6 has seen enough hours.

## 2. 20 missed names per tool
Drawn at random over the captures missed with CIC held out, one per capture in turn. Subdomain parts only, as v3 sees them (cut at 41 characters), from the public recordings of Korving-F, Tu et al. and GraphTunnel (cited in the README). Score: mean of the five seeds of v3, 1 is most tunnel-like. "Pushed down by": the features that lowered it most (SHAP, log-odds).

### dns2tcp

8 of 20 names score under 0.5; median 0.66.

| Name | v3 score | Pushed down by |
|---|---|---|
| `sisanrpkba` | 0.35 | ci_digit_ratio -3.1; ci_unique_char_ratio -1.2 |
| `0zcqycrgba` | 1.00 | ci_digit_ratio -2.3; ci_unique_char_ratio -1.8 |
| `xatecesfba` | 0.01 | ci_digit_ratio -3.1; bigram_llh -2.5 |
| `y7sbdqelceitk3+pglu7/co3e/bw0zhuzfmcengzs` | 0.99 | rare_bigram_share -3.5; ci_digit_ratio -2.1 |
| `ri0aegatba` | 0.22 | ci_digit_ratio -2.3; ci_unique_char_ratio -1.2 |
| `bp8aaacbcdu1ihnjb3bligdsb2jhbcbkew5hbwlji` | 1.00 | ci_digit_ratio -2.1; rare_bigram_share -1.5 |
| `bouaaaa9ba` | 0.60 | ci_digit_ratio -2.3; max_consonant_run -1.8 |
| `wwoadgarba` | 0.03 | ci_digit_ratio -3.1; bigram_llh -2.2 |
| `zp0amqa2ba` | 0.14 | ci_digit_ratio -1.5; alternation -1.4 |
| `rwiapabnba` | 0.16 | ci_digit_ratio -3.1; rare_bigram_share -1.2 |
| `b7kaswbjba` | 0.27 | ci_digit_ratio -2.3; rare_bigram_share -2.0 |
| `vuaahwamba` | 0.64 | ci_digit_ratio -3.1; max_consonant_run -1.1 |
| `ycyaaabcba` | 0.92 | ci_digit_ratio -3.1; max_consonant_run -0.5 |
| `mz4aaaaqba` | 0.94 | ci_digit_ratio -2.3; rare_bigram_share -1.2 |
| `svianqc1ba` | 0.06 | ci_digit_ratio -2.3; ci_unique_char_ratio -1.8 |
| `m0gaoaa/cdawigjyzcawmdowmdowmdowmdowmdowm` | 1.00 | ci_digit_ratio -2.9; rare_bigram_share -1.1 |
| `5agaaaa7ba` | 0.77 | max_consonant_run -1.8; ci_digit_ratio -1.5 |
| `m5qaggctcho9mde7mze6ki5hcmm9mde7mze6ki5hc` | 1.00 | rare_bigram_share -3.3; alternation -1.5 |
| `4zgalaayba` | 0.68 | ci_digit_ratio -2.3; max_consonant_run -1.1 |
| `ztuaawaeba` | 0.71 | ci_digit_ratio -3.1; max_consonant_run -1.1 |

### ozymandns

18 of 20 names score under 0.5; median 0.39.

| Name | v3 score | Pushed down by |
|---|---|---|
| `4350181-52575.id-36207.down.sshdns` | 0.41 | bigram_llh -2.3; ci_special_ratio -2.2 |
| `861-26233.id-26920.down.sshdns` | 0.23 | ci_special_ratio -2.7; bigram_llh -2.2 |
| `1343709-49041.id-64840.down.sshdns` | 0.40 | bigram_llh -2.5; ci_special_ratio -2.2 |
| `490721-20281.id-36207.down.sshdns` | 0.28 | bigram_llh -2.7; ci_special_ratio -2.3 |
| `5jxnw4jzncjntzk6rkvasfjodwuceqtrczj3rqv54` | 1.00 | rare_bigram_share -1.4; ci_digit_ratio -1.2 |
| `1343709-47133.id-64840.down.sshdns` | 0.49 | ci_special_ratio -2.2; bigram_llh -2.2 |
| `4915361-29394.id-36207.down.sshdns` | 0.41 | bigram_llh -2.4; ci_special_ratio -2.2 |
| `2245-19139.id-2529.down.sshdns` | 0.19 | ci_special_ratio -2.7; bigram_llh -2.5 |
| `1343709-1230.id-64840.down.sshdns` | 0.29 | bigram_llh -2.7; ci_special_ratio -2.3 |
| `3766301-57903.id-36207.down.sshdns` | 0.37 | bigram_llh -2.5; ci_special_ratio -2.2 |
| `2605-35860.id-2529.down.sshdns` | 0.26 | ci_special_ratio -2.7; bigram_llh -2.0 |
| `535825-62840.id-64840.down.sshdns` | 0.49 | ci_special_ratio -2.3; bigram_llh -1.7 |
| `2834161-12525.id-36207.down.sshdns` | 0.31 | bigram_llh -2.8; ci_special_ratio -2.2 |
| `2605-33268.id-53153.down.sshdns` | 0.30 | ci_special_ratio -2.6; bigram_llh -2.0 |
| `1343709-38878.id-64840.down.sshdns` | 0.50 | ci_special_ratio -2.2; bigram_llh -2.2 |
| `2308141-63475.id-36207.down.sshdns` | 0.46 | ci_special_ratio -2.2; bigram_llh -2.1 |
| `dyvnx2te3we3gzr622f2itjbvkq3mckcjiapamy.4` | 1.00 | rare_bigram_share -1.5; ci_digit_ratio -0.8 |
| `776725-16863.id-64840.down.sshdns` | 0.25 | bigram_llh -2.7; ci_special_ratio -2.3 |
| `4151521-57939.id-36207.down.sshdns` | 0.47 | ci_special_ratio -2.2; bigram_llh -2.0 |
| `2605-40430.id-53153.down.sshdns` | 0.28 | ci_special_ratio -2.6; bigram_llh -2.1 |

### dnsshell

7 of 20 names score under 0.5; median 0.76.

| Name | v3 score | Pushed down by |
|---|---|---|
| `786136444` | 0.00 | ci_vowel_ratio -2.6; ci_unique_char_ratio -1.4 |
| `1526354138.cmd7.62e285b1e79693e8a78a01e68` | 0.95 | alternation -0.4; ci_entropy -0.4 |
| `1361504441.cmd10633.202020202020202020202` | 0.64 | bigram_llh -1.8; ci_vowel_ratio -1.2 |
| `620956920` | 0.01 | ci_vowel_ratio -2.1; ci_entropy -1.2 |
| `1508501495.cmd37.e592a9673f3f09e68fa33fe7` | 0.96 | ci_entropy -0.4; alternation -0.4 |
| `530421997.cmd3877.202020202020202020e5b0b` | 0.99 | bigram_llh -0.2; max_consonant_run -0.2 |
| `645646185` | 0.01 | ci_vowel_ratio -2.2; ci_entropy -1.2 |
| `1529768214.cmd22.a39ce9818ee8ab81e5babeee` | 0.96 | ci_entropy -0.5; max_consonant_run -0.3 |
| `1146464025.cmd4371.0ae4b8bbe69cbae5908d3a` | 0.91 | rare_bigram_share -0.5; ci_entropy -0.4 |
| `745271838` | 0.00 | ci_vowel_ratio -2.5; ci_unique_char_ratio -1.9 |
| `668064466.cmd85.0a3309e799a56470ee9484e7a` | 0.99 | rare_bigram_share -0.5; ci_entropy -0.4 |
| `788685685.cmd9285.20202020202020202020202` | 0.63 | bigram_llh -1.4; ci_vowel_ratio -1.2 |
| `993277630` | 0.00 | ci_vowel_ratio -2.4; ci_entropy -1.9 |
| `1406675898.cmd76.e6b7a7e992ab205e517e793f` | 0.92 | ci_entropy -0.4; rare_bigram_share -0.4 |
| `1220382197.cmd5880.2020202020202020202020` | 0.54 | bigram_llh -1.3; ci_vowel_ratio -1.3 |
| `772234104` | 0.00 | ci_vowel_ratio -2.4; ci_entropy -1.9 |
| `310660802.cmd68.8c59e8b4ab3f2015642a111a5` | 0.97 | alternation -0.4; ci_entropy -0.3 |
| `1244399222.cmd3308.8de794a8e794b5e6b1a0e5` | 0.98 | rare_bigram_share -0.5; ci_entropy -0.4 |
| `899459837` | 0.00 | ci_vowel_ratio -2.5; ci_unique_char_ratio -1.4 |
| `870362477.cmd16.b7bd58e8a0a3e984b1efa3b5e` | 0.88 | ci_entropy -0.5; max_consonant_run -0.4 |

## 3. Why the names score low
- **dns2tcp:** most names are control messages of exactly 10 characters, base64 in lower case, ending in the same letters. Ten characters with few digits look like a made-up host name. The long ones, with data, score 0.99.
- **ozymandns:** the download side is a fixed template, `<number>-<number>.id-<number>.down.sshdns`. To v3 these are readable words and separators. The upload side (base32) scores 1.00.
- **dnsshell:** the download side is a bare number of 9 or 10 digits. With no letters the language features say nothing, and v3 gives 0.00. The upload side (`<number>.cmd<n>.<hex>`) scores 0.5 to 0.99.

**The common point: each name alone is weak evidence, but the names of one window are all built the same way.** v3 scores one name at a time and cannot see that.

## 4. What benign traffic looks like in the same windows
I also looked at benign windows of 10 minutes with 8 or more different names, before writing the plan, so the plan is **not** naive about these networks:
- **UFU:** lists of well-known sites with a search suffix attached. Ordinary words, long shared endings.
- **Tu:** host names with numbers in them, reversed addresses sent to block lists (four number labels, very regular), and a few services with random labels of one fixed length. **These last two look like dnsshell and dns2tcp; I expect false alarms there.**
- **GraphTunnel wildcard test** (what broke v8): random names, **one of each length from 1 to 63**. So the names are encoded-looking but not uniform. The tables used up to v9 cut names at 41 characters, which hid this. It is a habit of one test program: another scanner with a fixed length would look like a tunnel to v10.
