"""Unit test for the Belgrade ISP blind-test row parser. Needs no raw data (not in Git)."""
from src.experiments.blind_belgrade_isp import parse


def test_parse_milliseconds_benign():
    r = ["1.2.3.4", "x.com", "1624438272607", "False", "a.x.com"]
    assert parse(r, unit_ms=True) == (1624438272, "1.2.3.4", "a.x.com", False)


def test_parse_seconds_attack():
    r = ["10.0.0.9", "dnsresearch.ml", "1636816571", "True", "carweb.dnsresearch.ml"]
    assert parse(r, unit_ms=False) == (1636816571, "10.0.0.9", "carweb.dnsresearch.ml", True)


def test_parse_rejects_bad_rows():
    assert parse(["a", "b", "c"], unit_ms=True) is None                 # too few fields
    assert parse(["1.2.3.4", "x.com", "notanint", "False", "a.x.com"], unit_ms=True) is None
    assert parse(["1.2.3.4", "x.com", "123", "maybe", "a.x.com"], unit_ms=True) is None
