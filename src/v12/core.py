"""Detector v12: the frozen v3 + v6 + v11 files unchanged, wrapped by new code with three additions
(docs/v12_dev_pass_conditions.md). No domain allowlists.

1. Scope filter: a unit whose name cannot leave the network by standard is forced BENIGN -- single-label
   names and the reserved special-use suffixes resolved locally (.local, .localhost, .home.arpa, .invalid).
   .test / .example / reverse-DNS stay in scope (they can be delegated; the lab uses lab.test). Answer IPs
   are never used.
2. v6 within-window name-uniqueness gate: a v6 MALICIOUS unit whose uniqueness (distinct names / queries)
   is below a floor is downgraded to REVIEW (not silenced), so query-padding cannot hide a tunnel fully.
3. Retrained query-type layer with a minimum non-plain share AND an absolute non-plain count floor: a window
   may contribute only if it carries enough genuinely non-plain (not A/AAAA/PTR/HTTPS) queries.

The query-type MODEL reuses v11's feature pipeline unchanged (src.v11.core.qshares and SHARES) so the two
are comparable; v12 refits the weights and recalibrates, and adds the floor gate computed from the raw qtype.
"""
import numpy as np
import pandas as pd

from src.v4.longwin import registered_domain
from src.v10 import core as v10core
from src.v11 import core as v11core

SHARES, LENGTH, PER_HOUR, MIN_Q = v11core.SHARES, v11core.LENGTH, v11core.PER_HOUR, v11core.MIN_Q
ALERT_SHARE, REVIEW_SHARE = v11core.ALERT_SHARE, v11core.REVIEW_SHARE

# Reserved special-use suffixes resolved locally by standard (RFC 6762/6761/8375): they do not leave the
# network, so an exfiltration name cannot ride them. .test/.example are NOT here (delegable; lab uses .test).
LOCAL_SUFFIXES = (".local", ".localhost", ".home.arpa", ".invalid")
LOCAL_EXACT = frozenset({"localhost", "invalid", "local", "home.arpa"})
PLAIN_CODES = frozenset({1, 28, 12, 65})                 # A, AAAA, PTR, HTTPS by DNS type number


def out_of_scope(name):
    """True when the name (a query name or a registered domain) cannot leave the network by standard."""
    n = str(name).strip(".").lower()
    if n == "" or n == "-":
        return True
    if "." not in n:                                     # single-label (NetBIOS and the like)
        return True
    return n.endswith(LOCAL_SUFFIXES) or n in LOCAL_EXACT


def scope_mask(names):
    """Boolean array: True where the unit name is IN scope (should be scored)."""
    return ~np.array([out_of_scope(n) for n in names], bool)


def is_plain(qt):
    """Plain = A/AAAA/PTR/HTTPS, given query type as a string name or a DNS type number."""
    s = str(qt).strip().upper()
    if s in v11core.PLAIN:
        return True
    try:
        return int(float(s)) in PLAIN_CODES
    except (ValueError, TypeError):
        return False


def nonplain_per_window(ev, t0):
    """One row per (src code, registered domain, 10-min window): queries and the non-plain count/share.

    Same keying as v11core.qshares, so it joins to the model's share rows on (src, dom, w10).
    """
    src = pd.factorize(ev["src"])[0]
    dom = np.array([registered_domain(n)[1] for n in ev["name"]], dtype=object)
    w10 = np.floor((ev["ts"].to_numpy(float) - t0) / LENGTH).astype(int)
    npl = ~np.array([is_plain(q) for q in ev["qtype"].to_numpy()], bool)
    g = pd.DataFrame({"src": src, "dom": dom, "w10": w10, "np": npl.astype(float), "q": 1.0}).groupby(
        ["src", "dom", "w10"], sort=False).sum()
    g = g[g["q"] >= MIN_Q]
    return pd.DataFrame({"src": g.index.get_level_values("src"), "dom": g.index.get_level_values("dom"),
                         "w10": g.index.get_level_values("w10"), "queries": g["q"].to_numpy(),
                         "nonplain_count": g["np"].to_numpy(), "nonplain_share": (g["np"] / g["q"]).to_numpy()})


def unit_uniqueness(ev, t0):
    """distinct names / queries per (src code, registered domain, hour) unit."""
    from src.v4.longwin import HOUR
    src = pd.factorize(ev["src"])[0]
    dom = np.array([registered_domain(n)[1] for n in ev["name"]], dtype=object)
    hour = np.floor((ev["ts"].to_numpy(float) - t0) / HOUR).astype(int)
    g = pd.DataFrame({"src": src, "name": dom, "hour": hour, "q": ev["name"].to_numpy()}).groupby(
        ["src", "name", "hour"])["q"].agg(distinct="nunique", queries="size").reset_index()
    g["uniqueness"] = g["distinct"] / g["queries"].clip(lower=1)
    return g[["src", "name", "hour", "uniqueness"]]


def fit_layer(pos_shares, neg, benign_parts, pos_np, neg_np):
    """Refit the positive-weight logistic regression, derive the floor from the alerting tunnel windows,
    then recalibrate the two additive limits on benign windows WITH the floor applied.

    pos_shares, neg: share rows (tunnel, all benign). benign_parts: network -> benign share rows.
    pos_np: (nonplain_share, nonplain_count) for each tunnel row. neg_np: same for each benign row, aligned
    with the stacked order of benign_parts. Returns (model, alert, doubt, s_min, c_min).
    """
    X = np.vstack([pos_shares, neg]).astype(float)
    y = np.r_[np.ones(len(pos_shares)), np.zeros(len(neg))]
    w = np.r_[np.full(len(pos_shares), len(neg) / max(len(pos_shares), 1)), np.ones(len(neg))]
    model = v10core.Regression().fit(X, y, w)
    # provisional alert (no floor) to pick the detection-relevant tunnel windows
    prov = {n: model.score(np.asarray(v, float)) for n, v in benign_parts.items() if len(v)}
    prov_alert = float(v10core.limit(prov, ALERT_SHARE))
    ts = model.score(np.asarray(pos_shares, float))
    hit = ts >= prov_alert
    pos_np = np.asarray(pos_np, float)
    s_min = float(pos_np[hit, 0].min()) if hit.any() else 0.0
    c_min = float(pos_np[hit, 1].min()) if hit.any() else 0.0
    # recalibrate on benign with the floor: a below-floor window cannot alert, so score it -inf
    neg_np = np.asarray(neg_np, float)
    parts, off = {}, 0
    for n, v in benign_parts.items():
        v = np.asarray(v, float)
        if not len(v):
            continue
        sc = model.score(v)
        fnp = neg_np[off:off + len(v)]
        sc = np.where((fnp[:, 0] >= s_min) & (fnp[:, 1] >= c_min), sc, -np.inf)
        parts[n] = sc
        off += len(v)
    return model, float(v10core.limit(parts, ALERT_SHARE)), float(v10core.limit(parts, REVIEW_SHARE)), s_min, c_min
