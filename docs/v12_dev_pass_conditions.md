# v12 development pass conditions (pre-registered)

Committed **before any v12 model is fitted**. v12 is built and tuned on development data only; it is frozen
and carried to a blind test (`docs/blind_test_protocol_v12.md`) **only if every condition below holds**. If
any condition fails, v12 is not frozen and the result is reported as-is.

Date: 2026-12-22.

## Development data (nothing here is blind again)

- Existing development networks: CIC-Bell, Tu, GraphTunnel, UFU-EXF, Korving-F.
- Closed lab, test 1 (`lab/`, the committed run).
- The two CTU-SME-11 devices scored once in test 2 — **Windows7AD-1** and **iPhone-Xs-1** — are now
  development data.

Blind data (NOT touched here): CTU-SME-11 **Windows7full-2** and **Android Nokia-TA1043-1**, and lab v2.

## What v12 is

Frozen v3 + frozen v6 + frozen v11 files stay unchanged. v12 is **new code** that wraps them and adds, with
**no domain allowlists fitted to any data**:

1. **Scope filter.** A unit whose query name cannot leave the network by standard is not scored (forced
   BENIGN): single-label names (no dot), and the reserved special-use suffixes resolved locally by standard —
   `.local` (mDNS, RFC 6762), `.localhost`, `.home.arpa` (RFC 8375), `.invalid` (RFC 6761). `.test`,
   `.example` and reverse-DNS zones stay **in** scope (they can be delegated and reach an external server;
   the closed lab uses `lab.test`). Answer IPs are never used — an attacker controls the answers.

2. **v6 within-window name-uniqueness gate.** A v6 MALICIOUS unit whose within-window uniqueness
   (distinct names ÷ queries in the unit) is below a floor is **downgraded to REVIEW, not silenced**, so
   query-padding can make a tunnel look benign enough to lose the MALICIOUS verdict but cannot make it
   invisible. The floor is set from the **training tunnels**: the largest round value strictly below every
   training tunnel's within-window uniqueness (so no training tunnel is downgraded), fixed before the benign
   false-alarm counts are looked at. Investigation (part 2, `src/experiments/v12_investigate_v6.py`) chose
   this over a cross-day "name set stops growing" signal, which both failed to suppress one benign domain
   (`googlesyndication.com`, new-name fraction 0.75) and would have missed the dictionary-word tunnel
   (`words`, 0.002); within-window uniqueness separates every observed benign Google domain (≤ 0.063) from
   every observed tunnel (≥ 0.32).
   - **Fallback:** if the downgrade pushes REVIEW to ≥ 5 per source per day on any dev network or device,
     use the plain floor instead (suppress the unit fully to BENIGN) and report the padding evasion as a
     stated limitation.

3. **Retrained query-type layer.** The layer is refit on the same training half (dev records + odd lab runs),
   and a window may enter WEAK/ALERT only if its non-plain query share is at least `S_min` **and** its
   absolute non-plain query count is at least `C_min`. `S_min`, `C_min` are set so that no training tunnel
   window falls below both, fixed before the benign counts are looked at.

## Pass conditions (all must hold to freeze)

- **C1 — false alarms.** MALICIOUS false-alarm rate **< 1%** on every development network and on every
  device (CTU Windows7AD, iPhone-Xs). Measured on benign-labelled units only (test-2 rule: a unit counts
  only if every query in it is labelled benign; mixed/unlabelled excluded).
- **C2 — detection kept.** Per-tool detection and slow-tunnel detection **no more than 2 percentage points
  below v11** on the same data (lab test 1 per tool; development tunnels; v6's slow-tunnel catches).
- **C3 — review budget.** **REVIEW < 5 per source per day** on every development network and device.

## Reporting

A before/after (v11 → v12) table per fix, including an explicit **padding-evasion** test (interleave repeated
benign names with tunnel queries and show where the verdict lands).

## Decision

- If **C1, C2 and C3 all hold**, freeze v12 (fit once, commit its reference) and commit
  `docs/blind_test_protocol_v12.md`: the two unseen CTU devices above, then lab v2, same rules as test 2.
- If **any condition fails**, do **not** freeze v12; report the numbers as they are.
- If **any development network cannot be processed** (raw names unavailable), report that gate as **not
  tested** and do **not** freeze.
- No blind data is scored here.
