"""Detector v7: burst layer, conformal limits and the combination of three layers (docs/v7_plan.md).

Every layer says NO, WEAK or ALERT about a unit (one source, registered domain and active hour),
and whether it could look at the unit at all. v3 and v6 speak with their own frozen rules; the
burst layer looks at windows of 5 minutes and only counts: what it uses passed the checks of
src.v7.checks. Names are read by v3 alone.
"""
from itertools import product

import numpy as np
import pandas as pd

from src.v6 import core as v6

NO, WEAK, ALERT = 0, 1, 2
BENIGN, REVIEW, MALICIOUS = "BENIGN", "REVIEW", "MALICIOUS"
VOTES, SEEDS = 3, 5                                              # v3 alerts when 3 of its 5 seeds do, as on the dashboard
REVIEW_ALPHA = 0.01
LENGTHS, LENGTH = (300, 600), 300                                # 10 minutes failed the checks
SCORES, ALPHAS = ("count", "count and rhythm"), (0.001, 0.002, 0.005)
COMBINE = ("any", "not contradicted by all", "not contradicted")
CONFIGS = [{"score": s, "local": l, "alpha": a, "combine": c} for s, l, a, c in product(SCORES, (False, True), ALPHAS, COMBINE)]
LOCAL_QUANTILE = 0.995
TESTED = ["log_new", "new_ratio", "name_layer", "rhythm"]        # per window, in the checks; only log_new is used
TYPICAL_SD = 0.6                                                 # rhythm of a window with fewer than 3 gaps: unknown, so ordinary


def label(c):
    return f"{c['score']}{', local' if c['local'] else ''}, alpha={c['alpha']:.1%}, {c['combine']}"


def beat(sd):
    """1 for a machine-like beat, 0 for an irregular one or one that cannot be judged."""
    return np.clip(1 - np.nan_to_num(np.asarray(sd, float), nan=TYPICAL_SD) / TYPICAL_SD, 0, 1)


def burst_features(win):
    """log_new: names nobody asked for in the 24 h before; the rhythm of the last 6 hours."""
    return np.column_stack([np.log1p(win["n_new"].to_numpy(float)), beat(win["gap_sd_6h"])])


def tested_features(win, name_layer):
    """What the checks look at."""
    n = win["n_new"].to_numpy(float)
    return np.column_stack([np.log1p(n), n / win["n_queries"].to_numpy(float), np.asarray(name_layer, float), beat(win["gap_sd"])])


def unit_max(index, value, size):
    """Largest value per unit; -inf for a unit without a window."""
    out = np.full(size, -np.inf)
    np.maximum.at(out, index, value)
    return out


class Conformal:
    """p-value of a unit: share of the benign validation units that score at least as high, worst network.

    parts: network -> highest score of every scored benign unit. With at most alpha of them above, a new
    exchangeable benign unit is called with probability of at most alpha."""

    def __init__(self, parts):
        self.parts = {n: np.sort(np.asarray(s, float)) for n, s in parts.items()}

    def __call__(self, scores):
        s = np.asarray(scores, float)
        p = [(1 + len(v) - np.searchsorted(v, s, "left")) / (len(v) + 1) for v in self.parts.values()]
        return np.where(np.isneginf(s), 1.0, np.max(p, axis=0))


def score(F, model=None):
    """Score of every window: the count alone, or the regression of count and rhythm."""
    return F[:, 0] if model is None else model.decision_function(F)


def levels(p, alpha):
    return np.where(p <= alpha, ALERT, np.where(p <= REVIEW_ALPHA, WEAK, NO))


def combine(layers, seen, how):
    """Decision of every unit. layers: units x layers of NO, WEAK, ALERT; seen: the layer could look at the unit.

    any: one alert is enough. not contradicted: a layer that could look and says NO turns the alert
    into REVIEW. not contradicted by all: only when every other layer that could look says NO."""
    layers, seen = np.asarray(layers), np.asarray(seen, bool)
    alert, no = (layers == ALERT).any(axis=1), (layers == NO) & seen
    others = seen.sum(axis=1) - 1
    if how == "any":
        bad = np.zeros(len(layers), bool)
    elif how == "not contradicted":
        bad = no.any(axis=1)
    else:
        bad = (others > 0) & (no.sum(axis=1) >= others)
    doubt = (layers >= WEAK).any(axis=1)
    return np.where(alert & ~bad, MALICIOUS, np.where(doubt, REVIEW, BENIGN))


def v3_levels(votes):
    return np.where(votes >= VOTES, ALERT, np.where(votes >= 1, WEAK, NO))


def v6_levels(x, pair, level, rule, whitelist=frozenset()):
    """Levels of the frozen rule, and whether the pair was active long enough for it."""
    hit = v6.high(x, level, rule) & ~(x["name"].isin(whitelist).to_numpy() if whitelist else np.zeros(len(x), bool))
    alert = v6.persistent(pair, x["hour"], hit, rule["k"], rule["n"])
    seen = v6.persistent(pair, x["hour"], np.ones(len(x), bool), rule["k"], rule["n"])
    return np.where(alert, ALERT, np.where(hit, WEAK, NO)), seen
