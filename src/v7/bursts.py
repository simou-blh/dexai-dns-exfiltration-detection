"""SYNTHETIC bursts: a tunnel that speaks for 5 to 10 minutes, one to three times a day (docs/v7_plan.md).

Too short for the persistence of v6, and mostly too slow for the 60-second windows of v3.
Times and names only; nothing is ever sent.
"""
from itertools import product

import numpy as np

from src.v4.adversary import ORDINARY, STYLES, names, words

DEV_SEED, OUTER_SEED, OWN_SEED, PER_CELL = 2031, 2032, 20261220, 20
MINUTES, RATES, PER_DAY = (5, 10), (2, 4, 10), (1, 3)            # names per minute, bursts per day
CELL = ["minutes", "rate", "per_day"]


def times(minutes, rate, per_day, rng):
    """Seconds from 0 to 24 h: bursts in different hours, one name about every 60 / rate seconds."""
    n, gap = minutes * rate, 60.0 / rate
    hours = np.sort(rng.choice(24, per_day, replace=False))
    start = hours * 3600 + rng.uniform(0, 3600 - minutes * 60, per_day)
    return np.concatenate([s + np.cumsum(gap * (1 + rng.uniform(-0.3, 0.3, n))) - gap * 0.7 for s in start])


def with_lookups(t, sub, n_burst, rng):
    """0 to 1 ordinary lookup per name, inside the same bursts."""
    m = int(round(rng.uniform(0, 1) * len(t)))
    near = t[rng.integers(len(t), size=m)] + rng.uniform(0, 5, m)
    t = np.r_[t, near]
    sub = np.r_[sub, np.array(ORDINARY, dtype=object)[rng.integers(len(ORDINARY), size=m)]]
    o = np.argsort(t, kind="stable")
    return t[o], sub[o]


def word_bursts(seed, per_cell=PER_CELL):
    """Yield (cell, number, times, subdomain parts) of bursts of new names made of ordinary words."""
    rng, vocabulary, j = np.random.default_rng(seed), words(), 0
    for minutes, rate, per_day in product(MINUTES, RATES, PER_DAY):
        for _ in range(per_cell):
            t = times(minutes, rate, per_day, rng)
            sub = names(STYLES[rng.integers(len(STYLES))], len(t), rng, vocabulary)
            yield {"minutes": minutes, "rate": rate, "per_day": per_day}, j, *with_lookups(t, sub, per_day, rng)
            j += 1


def tool_burst(order, rate, rng):
    """Times and positions: the recorded names of a tool in their order, in three bursts of 10 minutes."""
    t = times(10, rate, 3, rng)[:len(order)]
    return t, order[:len(t)]
