# v13 development pass conditions (pre-registered) — last attempt

Committed **before any v13 model is fitted**. Same C1/C2/C3 limits as v12. v3, v6, v11 and v12 stay
unchanged; v13 is new code. If v13 fails, v3+v6 remains the final system and no further attempt is made.

Date: 2026-12-22.

## Why v13, and what changed from v12

v12 failed the pre-registered conditions (`docs/v12_dev_pass_conditions.md`, Outcome):
- **C1 (Windows7AD 1.31%)** — the v6 uniqueness floor rule collapsed to 0.0, because it was taken over
  *every* training tunnel unit and dev tunnels include low-uniqueness polling units (0.005), so the gate was
  inert and the benign Google v6 alerts survived.
- **C3 (Windows7AD 23 REVIEW/source/day)** — the query-type layer was calibrated without AD-style benign, so
  Active-Directory query-type noise still produced REVIEW.
- **C2 (UFU)** — the scope filter keyed on the registered domain, which for UFU dnscat2 is the dataset's
  stripped `-` placeholder, so scope forced the whole tunnel BENIGN.

v13 makes exactly three changes, each targeting one failure. Nothing else about the design changes.

1. **Scope from the raw query name, not the registered domain.** A unit is out of scope only if its raw
   names cannot leave the network by standard — a unit is kept if it has **any** routable raw name. A missing
   or `-` registered domain is never by itself a reason to skip; if the raw name is unavailable, the unit is
   kept in scope. (Reserved locally-resolved suffixes `.local`/`.localhost`/`.home.arpa`/`.invalid` and
   genuinely single-label raw names are still skipped.) The UFU dnscat2 raw name is `dnscat.<hex>` — dotted —
   so it is correctly kept; the stripped single-label form is not used for the scope decision.

2. **v6 uniqueness floor from only the training-half tunnel units that v6 actually ALERTS on.** The floor is
   the largest round value (0.05 grid) strictly below the minimum within-unit uniqueness of those units, so
   no v6-alerting training tunnel unit is dropped. A **plain floor** is used: a v6 MALICIOUS unit below the
   floor is suppressed to BENIGN (no downgrade to REVIEW), because the v12 analysis estimated that downgrading
   the ~103 benign Google alerts to REVIEW would itself break C3 (~7 REVIEW/source/day on two sources).
   **Padding evasion is a stated limitation:** an attacker who pads a tunnel unit with repeated benign names
   below the floor makes it BENIGN under v6; the padding-evasion test measures and reports this.

3. **Query-type layer retrained and calibrated with AD-style benign included, with a temporal holdout.** The
   CTU development traffic is split by day: the layer is fit and calibrated on the **earlier** days (together
   with the existing dev benign and lab benign), and **C1/C3 are checked on the later days only**. The fitted
   days are reported separately. The non-plain share+count floor of v12 is kept.

## Pass conditions (unchanged from v12; all must hold to freeze)

- **C1** — MALICIOUS false-alarm rate **< 1%** on every development network and device.
- **C2** — per-tool and slow-tunnel detection **no more than 2 percentage points below v11** on the same data.
- **C3** — **REVIEW < 5 per source per day** on every development network and device.

## Evaluation discipline

**Every gate is evaluated on data not used for fitting.**
- CTU devices: C1/C3 on the **later** days only (earlier days were used to calibrate).
- Lab: C2 on the **held-out even runs** (leave-one-tool-out; odd runs trained the layer).
- Dev networks: the query-type layer's benign calibration uses a **time-earlier split** of each network's
  windows; C1/C3 for the query-type layer are measured on the **later** split. v6 is frozen and not fit; its
  false alarms are measured, and because scope and the uniqueness floor only ever suppress, v13's v6 MALICIOUS
  count is ≤ v11's on every network — reported as such.
- Dev tunnel safety (C2): scope and the floor are checked against every extracted dev tunnel; by the floor's
  construction no v6-alerting training tunnel unit is dropped, and scope must drop no dev tunnel.

A before/after (v11 → v13) table per fix is reported, with the padding-evasion test.

## Decision

- If **C1, C2 and C3 all hold on held-out data**, freeze v13 (fit once, commit its reference) and write and
  commit `docs/blind_test_protocol_v13.md` (unseen CTU **Windows7full-2** and **Android Nokia-TA1043-1**, then
  lab v2, same rules as test 2). Then stop without touching blind data.
- If **any condition fails**, do **not** freeze, do **not** retune, report, and keep **v3+v6** as the final
  system.
- If **any development network cannot be processed**, report that gate as not tested and do not freeze.
- No blind data is scored here.

## Outcome — v13 is NOT frozen; v3+v6 stays the final system

Fitted once on development data only (v6 plain uniqueness floor = **0.45**; the minimum within-unit
uniqueness of the v6-alerting training tunnel units was 0.496, well above the benign Google v6 alerts at
≤ 0.063, so the floor separates them). Every gate below is on data **not** used for fitting.

**What v13 fixed (its three target failures from v12), all verified on held-out data:**

| Fix | v12 failure | v13 held-out result |
|---|---|---|
| 1. Raw-name scope | UFU dnscat2 forced BENIGN by the `-` registered domain | UFU re-extracted with the dotted `dnscat.<hex>` raw name; **0 of 966** dnscat2 units out of scope; **0** dev tunnel units out of scope on any network |
| 2. v6 plain floor from v6-alerting tunnels | floor collapsed to 0.0 (inert) → C1 Windows7AD 1.31% | floor 0.45; Windows7AD held-out C1 **3.41% → 0.838%** (< 1%); v13 v6-MALICIOUS ≤ v11 on every net |
| 3. Query-type retrained with AD-style benign + temporal holdout | C3 Windows7AD 23 REVIEW/src/day | Windows7AD held-out C3 **32 → 3** REVIEW/src/day; iPhone-Xs C1 0%, C3 0 |

v13 therefore passes **C1, C2 and C3 on both CTU devices** and passes C2 on the lab (dnscat2/dnsshell/iodine/words
all 1.0 → 1.0, leave-one-tool-out held-out even runs).

**Why it is still not frozen — the gates are absolute and must hold on *every* dev network:**

- **C3 FAILS on GraphTunnel.** Held-out benign traffic produces up to **236 REVIEW per source per day**
  (limit < 5) — **identical for v11 and v13**, so it is produced by the frozen v3/v6 stack, not the
  retrained query-type layer. v13 cannot lower it without changing v3/v6, which this pre-registration
  forbids. (Combined held-out MALICIOUS C1 passes everywhere tested: GraphTunnel 0.043%, Tu ALEXA 0%,
  Tu daily 0.081%, UFU 0% — all < 1%.)
- **CIC was never processed** into the raw-name development set (only GraphTunnel, Korving, Tu, UFU were
  extracted; CIC carries no query-type field). Its scope/floor gate is therefore **NOT TESTED**, which by
  the rule above independently blocks a freeze.

**Stated limitation (padding evasion).** The plain floor is evadable in principle: padding a tunnel unit
with benign names below the floor drives its uniqueness down (30 tunnel queries: 1.0 → 0.058 at 500 pads).
In the test every padded unit still scored MALICIOUS — but only because **v3** caught the random tunnel
names, not because the floor held. Floor evasion is thus not isolated by this test and remains a real
weakness of the v6 layer.

**Decision.** Per the pre-registration: **v13 is not frozen, not retuned.** The reference JSON is left
uncommitted. **v3+v6 remains the final system.** This was the last attempt; no further attempt is made.
`docs/blind_test_protocol_v13.md` is deliberately **not** written (it was freeze-only), and **no blind
data was scored.** The CTU-SME-11 test-2 result stands as recorded: v3+v6 and v11 both missed the 1%
MALICIOUS target on Windows7AD (`docs/results_chapter.md`).
