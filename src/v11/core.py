"""Detector v11: v3 + v6 + an additive layer that reads the query-type mix of a window (docs/blind_test_protocol_v11.md).

A window is one source, one registered domain and 10 minutes with at least 5 queries. The layer reads the
share of each record type in the window (the mix over the window, never the type of one query, which the
standing rule forbids as a shortcut). The five shares are the ONLY features: rcode/NXDOMAIN rate and
response size have no data source in the lab (section 8 of the protocol) and most development networks, so
they are dropped, never imputed. Every share is in [0, 1] and the model may only raise a window's score with
it. The decision is additive: nothing lowers v3 or v6.

The shares and their leak-check verdicts are the ones v7 already committed in results/tables/v7_checks.csv:
each share passes the shortcut (|rho| < 0.7) and place (AUC < 0.9) checks with one direction everywhere the
query type exists; "missing in CIC" is anticipated by the protocol (marked missing, never imputed).
"""
import numpy as np
import pandas as pd

from src.v4.longwin import HOUR, registered_domain
from src.v10 import core as v10core

LENGTH = v10core.LENGTH                          # 600 s, as in v7's records and v10's windows
PER_HOUR = int(round(HOUR / LENGTH))             # 10-minute windows per hour
MIN_Q = 5                                        # at least five queries, as in build_v7_records
SHARES = ["share_txt", "share_null", "share_cname", "share_mx_srv", "share_other"]
ALERT_SHARE, REVIEW_SHARE = 0.0005, v10core.REVIEW_SHARE   # same calibration shares as v10's structure layer

# One query-type string (bind's text log) -> the records bucket. TYPES of build_v7_records: txt=16, null=10,
# cname=5, mx_srv=15/33. "other" = any type that is not A, AAAA, PTR or HTTPS (an unknown TYPExxxxx included).
BUCKET = {"TXT": "txt", "NULL": "null", "CNAME": "cname", "MX": "mx_srv", "SRV": "mx_srv"}
NAMED = {"TXT", "NULL", "CNAME", "MX", "SRV"}
PLAIN = {"A", "AAAA", "PTR", "HTTPS"}


def qshares(ev):
    """One row per (src code, registered domain, 10-min window) with >= MIN_Q queries: the five shares + keys.

    ev: a frame with ts, a source column `src`, name, qtype. src is factorised the same way the frozen
    v3/v6 units are (pd.factorize of the same column), so a window maps onto a unit by (src, name=domain, hour).
    """
    t0 = float(ev["ts"].min())
    src = pd.factorize(ev["src"])[0]
    dom = np.array([registered_domain(n)[1] for n in ev["name"]], dtype=object)
    w10 = np.floor((ev["ts"].to_numpy(float) - t0) / LENGTH).astype(int)
    qt = ev["qtype"].astype(str).str.upper().to_numpy()
    df = pd.DataFrame({"src": src, "dom": dom, "w10": w10})
    for b in ("txt", "null", "cname", "mx_srv"):
        df[f"share_{b}"] = np.array([BUCKET.get(t) == b for t in qt], float)
    df["share_other"] = np.array([(t not in PLAIN) and (t not in NAMED) for t in qt], float)
    df["q"] = 1.0
    g = df.groupby(["src", "dom", "w10"], sort=False).sum()
    g = g[g["q"] >= MIN_Q]
    for c in SHARES:
        g[c] = g[c] / g["q"]
    g["hour"] = (g.index.get_level_values("w10") // PER_HOUR).astype(int)
    return g.reset_index()


def fit_layer(pos, neg, benign_parts):
    """Positive-weight logistic regression on the shares, with the two additive limits from the benign windows.

    pos, neg: arrays of share rows (tunnel, benign). benign_parts: network -> benign share rows, for the
    tie-aware limit (a window must clear the lowest score that at most ALERT_SHARE of every network reaches).
    Returns the fitted model and the two thresholds.
    """
    X = np.vstack([pos, neg]).astype(float)
    y = np.r_[np.ones(len(pos)), np.zeros(len(neg))]
    w = np.r_[np.full(len(pos), len(neg) / max(len(pos), 1)), np.ones(len(neg))]
    model = v10core.Regression().fit(X, y, w)
    parts = {n: model.score(np.asarray(v, float)) for n, v in benign_parts.items() if len(v)}
    return model, float(v10core.limit(parts, ALERT_SHARE)), float(v10core.limit(parts, REVIEW_SHARE))
