"""Detector v8: v3 + v6 + a burst layer that counts names that look encoded (docs/v8_plan.md).

A name looks encoded when its v3 name score is at or above a cutoff. The burst layer counts such
names per source, registered domain and window of 5 or 10 minutes, and compares the count with a
global floor and with the source's own baseline. The decision is additive: nothing lowers an alert.
"""
from itertools import product

import numpy as np
import pandas as pd

from src.v7.core import ALERT, BENIGN, MALICIOUS, NO, REVIEW, WEAK, unit_max, v3_levels, v6_levels  # noqa: F401

CUTOFFS = (0.5, 0.9, 0.99, 0.999)
LENGTHS, FLOORS, QUANTILES = (300, 600), (8, 12, 16, 24, 40, 80), (0.99, 1.0)
VARIANTS = list(product(CUTOFFS, LENGTHS, (False, True)))        # what the checks look at: cutoff, length, only new names
CONFIGS = [{"cutoff": c, "length": s, "new": n, "quantile": q, "floor": f} for (c, s, n), q, f in product(VARIANTS, QUANTILES, FLOORS)]


def variant(c):
    return c["cutoff"], c["length"], c["new"]


def label(c):
    return f"score >= {c['cutoff']}, {c['length'] // 60} min{', new names' if c['new'] else ''}, own {c['quantile']:.0%}, floor {c['floor']}"


def count(encoded, n_new, new):
    """Encoded names of a window; with `new` at most as many as were not asked for in 24 hours."""
    encoded = np.asarray(encoded, float)
    return np.minimum(encoded, np.asarray(n_new, float)) if new else encoded


def unit_count(index, value, size):
    """Highest window of every unit, 0 without a window."""
    return np.maximum(unit_max(index, value, size), 0.0)


def source_limits(src, baseline, best, quantile):
    """Source -> percentile of its own baseline units. A source without a baseline is missing: only the floor counts."""
    b = np.asarray(baseline, bool)
    return pd.Series(np.asarray(best, float)[b]).groupby(np.asarray(src)[b]).quantile(quantile, interpolation="higher")


def levels(best, limit, floor):
    """ALERT over the floor and over the source's own limit; WEAK over the floor only."""
    best = np.asarray(best, float)
    return np.where(best < floor, NO, np.where(best > limit, ALERT, WEAK))


def decide(*layers):
    """Additive: one alert is enough, a doubt is REVIEW, and no layer can lower another."""
    top = np.max(np.column_stack(layers), axis=1)
    return np.where(top == ALERT, MALICIOUS, np.where(top == WEAK, REVIEW, BENIGN))
