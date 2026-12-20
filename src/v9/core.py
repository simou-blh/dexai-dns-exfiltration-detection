"""Detector v9: v3 + v6 + abstention on bursts of encoded names (docs/v9_plan.md).

One burst of a source to a domain is REVIEW. A burst that begins within 24 hours of the end of the one
before is MALICIOUS. The decision is additive: nothing lowers v3 or v6.
"""
from itertools import product

import numpy as np

from src.v8 import core as v8
from src.v8.core import ALERT, BENIGN, FLOORS, MALICIOUS, NO, REVIEW, WEAK, decide, variant  # noqa: F401

LENGTH = 600                                                     # the 5-minute variants failed the checks of v8
QUIET, MEMORY = 3, 144                                           # whole windows: 30 minutes, 24 hours
OWN = 0.99
CONFIGS = [{"cutoff": c, "length": s, "new": n, "own": own, "floor": f}
           for (c, s, n), own, f in product(v8.VARIANTS, (False, True), FLOORS) if s == LENGTH]


def label(c):
    return f"score >= {c['cutoff']}, {c['length'] // 60} min{', new names' if c['new'] else ''}{f', own {OWN:.0%}' if c['own'] else ''}, floor {c['floor']}"


def is_burst(count, limit, floor):
    """The count reaches the floor and passes the limit of the source (-1 when there is none)."""
    count = np.asarray(count, float)
    return (count >= floor) & (count > limit)


def number(group, window):
    """Bursts of the group so far in an unbroken chain (each within 24 h of the one before), for every burst window.

    group, window: integers, sorted by group and then window, burst windows only. 1 means a first burst."""
    group, window = np.asarray(group), np.asarray(window)
    if not len(group):
        return np.zeros(0, int)
    quiet = np.diff(window, prepend=window[0]) - 1
    far = np.r_[True, group[1:] != group[:-1]] | (quiet > MEMORY)        # another group, or the memory is empty
    n = np.cumsum(far | (quiet >= QUIET))
    return n - np.maximum.accumulate(np.where(far, n, 0)) + 1


def unit_bursts(unit, group, window, hit, size):
    """Highest burst number of every unit, 0 without a burst. Rows sorted by group and window."""
    out = np.zeros(size, int)
    np.maximum.at(out, unit[hit], number(group[hit], window[hit]))
    return out


def levels(bursts):
    return np.where(bursts >= 2, ALERT, np.where(bursts == 1, WEAK, NO))
