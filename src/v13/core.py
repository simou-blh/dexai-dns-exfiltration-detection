"""Detector v13 (last attempt): the frozen v3 + v6 + v11 + v12 files unchanged, wrapped by new code with the
three changes pre-registered in docs/v13_dev_pass_conditions.md. v13 reuses v12's query-type pipeline, floor
and uniqueness helpers; only the three targeted pieces differ.

1. Scope is decided from the RAW query name, not the registered domain. A unit is kept if it has ANY routable
   raw name; a missing/`-` registered domain is never by itself a reason to skip. (Reserved locally-resolved
   suffixes and genuinely single-label raw names are still skipped.)
2. The v6 uniqueness floor is a plain floor (suppress MALICIOUS -> BENIGN, no downgrade); its value is set in
   src/v13/final.py from the training tunnel units that v6 actually alerts on.
3. The query-type layer is calibrated with AD-style benign (CTU earlier days) added; see src/v13/final.py.
"""
import numpy as np
import pandas as pd

from src.v4.longwin import HOUR, registered_domain
from src.v12 import core as v12core

# reuse v12's unchanged pieces
SHARES, LENGTH, PER_HOUR, MIN_Q = v12core.SHARES, v12core.LENGTH, v12core.PER_HOUR, v12core.MIN_Q
ALERT_SHARE, REVIEW_SHARE = v12core.ALERT_SHARE, v12core.REVIEW_SHARE
nonplain_per_window, unit_uniqueness, is_plain, fit_layer = (
    v12core.nonplain_per_window, v12core.unit_uniqueness, v12core.is_plain, v12core.fit_layer)
out_of_scope = v12core.out_of_scope                       # same name-level test, now applied to RAW names


def unit_scope(ev, t0):
    """Per (src code, registered domain, hour) unit: in scope if it has ANY routable raw query name.

    A missing/`-` registered domain is not a reason to skip; the decision is on the raw names themselves.
    """
    src = pd.factorize(ev["src"])[0]
    dom = np.array([registered_domain(n)[1] for n in ev["name"]], dtype=object)
    hour = np.floor((ev["ts"].to_numpy(float) - t0) / HOUR).astype(int)
    routable = ~np.array([out_of_scope(n) for n in ev["name"]], bool)   # raw-name decision
    g = pd.DataFrame({"src": src, "name": dom, "hour": hour, "routable": routable}).groupby(
        ["src", "name", "hour"])["routable"].any().reset_index().rename(columns={"routable": "in_scope"})
    return g
