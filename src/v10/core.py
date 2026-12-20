"""Detector v10: v3 + v6 + a layer that reads how the names of one window are built (docs/v10_plan.md).

A window is one source, one registered domain and 10 minutes, with at least 8 different names. Every feature
lies between 0 and 1 and is meant to be higher for a tunnel; the model may only raise its score with it.
The decision is additive: nothing lowers v3 or v6.
"""
import re
from collections import Counter
from itertools import product

import numpy as np

from src.tunnel import layers as la
from src.v3.core import threshold
from src.v8.core import ALERT, BENIGN, MALICIOUS, NO, REVIEW, WEAK, decide, unit_max, v3_levels, v6_levels  # noqa: F401

LENGTH, MIN_NAMES, MAX_NAMES = 600, 8, 200
STRUCTURE = ["length_same", "labels_same", "shape_same", "alphabet", "counter", "shared"]
FEATURES = [*STRUCTURE, "log_new", "encoded"]
NEW_SCALE = np.log1p(MAX_NAMES)
DIGITS, LETTERS = "0123456789", "abcdefghijklmnopqrstuvwxyz"
ALPHABETS = [DIGITS, DIGITS + LETTERS[:6], LETTERS + "234567", LETTERS + DIGITS + "+/-_"]        # digits, hex, base32, base64 in lower case
REVIEW_SHARE = 0.005
CONFIGS = [{"encoded": e, "model": m, "share": a, "names": n} for e, m, a, n in product((False, True), ("regression", "trees"), (0.0, 0.0002, 0.0005), (8, 16))]
_RUN, _NUMBER = re.compile(r"[^0-9._-]+"), re.compile(r"[0-9]+")


def label(c):
    return f"{'structure and encoded' if c['encoded'] else 'structure'}, {c['model']}, {c['share']:.2%} of units, {c['names']} names"


def top(values):
    return Counter(values).most_common(1)[0]


def shape(name):
    """Template of a name: a run of digits is 9, any other run is a, separators stay."""
    return _NUMBER.sub("9", _RUN.sub("a", name))


def alphabet(text):
    """Best fit of the characters to one alphabet: share inside times evenness of use."""
    n, best = Counter(text), 0.0
    total = sum(n.values())
    for a in ALPHABETS:
        c = np.array([n[x] for x in a if n[x]], float)
        if len(c) > 1:
            p = c / c.sum()
            best = max(best, c.sum() / total * float(-(p * np.log2(p)).sum()) / np.log2(len(a)))
    return best


def counter(names):
    """|share of steps up - share of steps down| of the number at the same place of consecutive names, best place."""
    numbers, best = [[int(x[-15:]) for x in _NUMBER.findall(s)] for s in names], 0.0
    for k in range(min(4, max(map(len, numbers)))):
        v = np.array([x[k] if len(x) > k else np.nan for x in numbers], float)
        best = max(best, abs(float(np.sum(np.sign(np.diff(v)[~np.isnan(np.diff(v))])))) / (len(names) - 1))
    return best


def common(a, b):
    """Length of the common beginning of two strings."""
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def shared(names):
    out = []
    for a, b in zip(names, names[1:]):
        size = min(len(a), len(b))
        out.append(min(common(a, b) + common(a[::-1], b[::-1]), size) / size)
    return float(np.mean(out))


def structure(names):
    """The six structure features of the subdomain parts of a window, in order of appearance. The bare domain is no name."""
    names = [s for s in names if s]
    if len(names) < MIN_NAMES - 1:
        return dict.fromkeys(STRUCTURE, 0.0)
    labels = [s.split(".") for s in names]
    longest = [max(x, key=len) for x in labels]
    size = np.array([len(x) for x in longest])
    n = len(names)
    return {"length_same": max(int((np.abs(size - v) <= 1).sum()) for v in np.unique(size)) / n, "labels_same": top(map(len, labels))[1] / n,
            "shape_same": top(map(shape, names))[1] / n, "alphabet": alphabet("".join(longest)), "counter": counter(names), "shared": shared(names)}


def log_new(n_new):
    return np.minimum(np.log1p(np.asarray(n_new, float)) / NEW_SCALE, 1.0)


class Regression:
    """Logistic regression in which every weight is positive: features with a negative weight are removed and it is fitted again."""

    def fit(self, X, y, w):
        self.cols = list(range(X.shape[1]))
        while self.cols:
            self.model = la.fit_weighted(la.build_model({"family": "logreg", "C": 1.0}, 42), X[:, self.cols], y, w)
            coef = self.model.steps[-1][1].coef_[0]
            if (coef >= 0).all():
                break
            self.cols = [c for c, v in zip(self.cols, coef) if v >= 0]
        return self

    def score(self, X):
        return self.model.predict_proba(X[:, self.cols])[:, 1].astype(float) if self.cols else np.zeros(len(X))


class Trees:
    def fit(self, X, y, w):
        m = la.build_model({"family": "xgboost", "n": 100, "depth": 3}, 42)
        self.model = la.fit_weighted(m.set_params(monotone_constraints="(" + ",".join("1" * X.shape[1]) + ")"), X, y, w)
        return self

    def score(self, X):
        return self.model.predict_proba(X)[:, 1].astype(float)


MODELS = {"regression": Regression, "trees": Trees}


def limit(parts, share):
    """Lowest score that at most `share` of the units of every network reach. parts: network -> highest score of every scored unit."""
    return threshold(np.concatenate(list(parts.values())), np.ones(sum(map(len, parts.values()))), np.repeat(list(parts), [len(v) for v in parts.values()]), share)


def levels(score, alert, doubt):
    return np.where(score >= alert, ALERT, np.where(score >= min(doubt, alert), WEAK, NO))
