# Amendment to the own-traffic blind test: detector v7 is added

Written and committed on 2026-12-20, at the owner's request, **while the capture is running, before anyone has read it and before any v7 code or result exists**. It is a separate file so that `docs/blind_test_protocol_own.md` stays identical to the version the capture started with. Nothing in that protocol changes: data, rules, frozen files, targets and expectations of v3, v5 and v6 are as they were.

## 1. What is added
- **Detector v7** (`docs/v7_plan.md`, written after this file) is developed on the development data only: CIC, UFU, Tu, GraphTunnel, Korving-F and Bubnov. The capture is not opened for it.
- v7 is frozen before it is scored: section 5 will list its files with their git blob ids, in a commit made before the scoring. Until then nothing of v7 may read the capture.
- **Order:** the capture ends; v3, v5 and v6 are scored once as their protocol says and their raw tables are committed; then v7 is scored, **once**, by its own command, and its raw table is committed before the interpretation. v7 is not changed after any of these results.
- v7 is scored whatever its development result is. If it does not beat v3 + v6 in development, v3 + v6 stay the final detectors and this score is information only.

## 2. Rules for v7
- The same 48 recorded hours, the same baseline (first 24 recorded hours, not scored) and the same units as v5 and v6: one registered domain and one active hour with at least 5 queries in 24 h. A window of 60 seconds or of 5 to 10 minutes counts in the unit of its domain and of the hour in which it begins.
- **The log holds times and names only.** So the version of v7 that is scored here uses no record type and no response size, even if these help in development.
- v7 gives MALICIOUS, REVIEW or BENIGN for each unit. **A false positive is a unit called MALICIOUS.** REVIEW is never an alert; its share is reported next to it and cannot turn a miss into a pass.
- Every query counts as benign. No alert is relabelled.
- Detection is measured on the same 300 injected SYNTHETIC tunnels (seed 20261219) and, apart from them, on SYNTHETIC bursts with **seed 20261220**. Both are reported without a target.
- Reported next to v7, on the same units and tunnels: v3 + v6, meaning a unit alerted by either of them.

## 3. Target, fixed now
- **v7: under 1% of units called MALICIOUS.**
- The targets of v3 (under 2% of windows) and of v6 (under 1% of units, and at least 80% of the injected tunnels) do not change.

## 4. Expectations, written now
- **False positives of v7: 0.2 to 2.5%, about even between a pass and a miss.** It adds a layer to two detectors, and a layer can only add alerts unless the disagreement rule removes some. One chatty domain can break the limit alone.
- v7 raises more alerts than v6 alone, and at most as many as v3 or v6 or the new layer together.
- REVIEW: 0.5 to 5% of units.
- Injected tunnels: 50 to 80%, within 5 points of v3 + v6. The set is slow, and the new layer looks at minutes.
- The fixed set of 16 names stays mostly missed.
- SYNTHETIC bursts: v7 detects clearly more than v3 + v6, at least 20 points. This is the reason to build it. If it fails here, v7 has no use.

## 5. Frozen files of v7
To be added in a commit of its own when v7 is frozen, before any scoring.
