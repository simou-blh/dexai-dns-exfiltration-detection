"""The central DNS server reader: a COPY of a BIND, dnsmasq or Unbound query log -> (time, client, name, type).
Only those four fields come out; unreadable lines are counted and never raise; a growing file is followed
across rotation. Synthetic .test names and documentation addresses only."""
import random

import pytest

from src.live import dnslog
from src.live.dnslog import Follower, Query

BIND = "23-Dec-2026 10:{m:02d}:{s:02d}.250 client @0x7f8b2c00b2a8 {a}#40211 ({n}): query: {n} IN {t} +E(0)K (192.0.2.53)"
DNSMASQ = "Dec 23 10:{m:02d}:{s:02d} dnsmasq[612]: query[{t}] {n} from {a}"
UNBOUND = "[{e}] unbound[812:0] info: {a} {n}. {t} IN"


def bind(i, a="192.0.2.10", n=None, t="A"):
    return BIND.format(m=i // 60 % 60, s=i % 60, a=a, n=n or f"h{i}.portail.test", t=t)


def write(p, lines, mode="a"):
    with open(p, mode, encoding="utf-8", newline="\n") as h:
        h.write("".join(x + "\n" for x in lines))


def names(qs):
    return [q.name for q in qs]


@pytest.mark.parametrize("kind, line, want", [
    ("bind", bind(5, "192.0.2.10", "www.portail.test", "A"), ("192.0.2.10", "www.portail.test", "A")),
    ("bind", "23-Dec-2026 10:00:05.250 queries: info: client @0x7f 2001:db8::5#53 (X.Test): view lab: query: X.Test IN TXT -E(0)D (192.0.2.53)",
     ("2001:db8::5", "x.test", "TXT")),
    ("bind", "2026-12-23T10:00:05.250Z client 192.0.2.9#1 (a.test): query: a.test IN AAAA +", ("192.0.2.9", "a.test", "AAAA")),
    ("dnsmasq", DNSMASQ.format(m=0, s=5, t="A", n="www.portail.test", a="192.0.2.11"), ("192.0.2.11", "www.portail.test", "A")),
    ("dnsmasq", "Dec 23 10:00:05 gw dnsmasq[612]: 7 192.0.2.11/40211 query[TXT] k.portail.test from 192.0.2.11",
     ("192.0.2.11", "k.portail.test", "TXT")),
    ("unbound", UNBOUND.format(e=1766484902, a="192.0.2.12", n="www.portail.test", t="HTTPS"), ("192.0.2.12", "www.portail.test", "HTTPS")),
    ("unbound", "Dec 23 10:00:05 unbound[812:0] info: 192.0.2.12 x.test. MX IN", ("192.0.2.12", "x.test", "MX")),
])
def test_each_server_log_gives_only_time_client_name_and_type(kind, line, want):
    q = dnslog.Parser(kind, year=2026)(line)
    assert isinstance(q, Query) and (q.client, q.name, q.qtype) == want and q.ts > 1.7e9
    assert set(vars(q)) == {"ts", "client", "name", "qtype"}                # nothing else is kept


def test_bind_time_is_read_in_the_zone_of_the_server():
    utc = dnslog.Parser("bind")(bind(0)).ts
    assert dnslog.Parser("bind", tz="Africa/Algiers")(bind(0)).ts == utc - 3600


@pytest.mark.parametrize("kind, line", [
    ("bind", "23-Dec-2026 10:00:05.250 general: info: zone test/IN: loaded serial 1"),
    ("dnsmasq", "Dec 23 10:00:05 dnsmasq[612]: reply www.portail.test is NXDOMAIN"),
    ("dnsmasq", "Dec 23 10:00:05 dnsmasq[612]: forwarded www.portail.test to 192.0.2.1"),
    ("unbound", "[1766484902] unbound[812:0] info: 192.0.2.12 www.portail.test. A IN NOERROR 0.000000 0 45"),
    ("unbound", "[1766484902] unbound[812:0] notice: init module 0: validator"),
])
def test_answers_and_other_server_lines_are_not_queries(kind, line):
    c = dnslog.Counts()
    assert dnslog.parse_line(dnslog.Parser(kind, year=2026), line.encode(), c) is None
    assert (c.other, c.unreadable, c.queries) == (1, 0, 0)


@pytest.mark.parametrize("raw", [
    b"garbage", b"\xff\xfe\x00 binary", bind(1, a="999.1.1.1").encode(), bind(1).replace("10:00", "99:00").encode(),
    bind(1)[:40].encode(), b"x" * 10_000, bind(1).replace("Dec", "Foo").encode(),
])
def test_an_unreadable_line_is_counted_and_never_raises(raw):
    c = dnslog.Counts()
    assert dnslog.parse_line(dnslog.Parser("bind"), raw, c) is None and c.unreadable == 1


def test_random_bytes_never_crash_the_follower(tmp_path):
    rng = random.Random(7)
    p = tmp_path / "q.log"
    blob = b"".join(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 200))) + b"\n" for _ in range(300))
    p.write_bytes(blob + (bind(3) + "\n").encode())
    f = Follower(p, "bind")
    got = f.poll()
    assert names(got)[-1] == "h3.portail.test" and f.counts.unreadable > 200


def test_a_growing_file_is_followed_and_a_cut_line_waits(tmp_path):
    p = tmp_path / "q.log"
    write(p, [bind(i) for i in range(3)], "w")
    f = Follower(p, "bind")
    assert names(f.poll()) == ["h0.portail.test", "h1.portail.test", "h2.portail.test"]
    assert f.poll() == []                                                 # nothing new
    line = bind(3)
    with open(p, "a", encoding="utf-8", newline="\n") as h:
        h.write(line[:30])                                                # the copy stops in the middle of a line
    assert f.poll() == [] and f.counts.unreadable == 0
    with open(p, "a", encoding="utf-8", newline="\n") as h:
        h.write(line[30:] + "\n")
    assert names(f.poll()) == ["h3.portail.test"] and f.counts.queries == 4


def test_a_rotation_by_rename_finishes_the_old_file_then_reads_the_new_one(tmp_path):
    p = tmp_path / "queries.log"
    write(p, [bind(i) for i in range(3)], "w")
    f = Follower(p, "bind")
    f.poll()
    write(p, [bind(3), bind(4)])                                          # written after the last read ...
    p.rename(tmp_path / "queries.log.0")                                  # ... then BIND rotates (versions 3)
    write(p, [bind(5)], "w")
    assert names(f.poll()) == ["h3.portail.test", "h4.portail.test", "h5.portail.test"]
    assert f.counts.rotations == 1 and f.counts.lost_rotation == 0


def test_a_rotation_whose_old_file_is_gone_is_counted_as_lost(tmp_path):
    p = tmp_path / "queries.log"
    write(p, [bind(i) for i in range(3)], "w")
    f = Follower(p, "bind")
    f.poll()
    write(p, [bind(3)])
    p.rename(tmp_path / "elsewhere.txt")
    write(p, [bind(5)], "w")
    assert names(f.poll()) == ["h5.portail.test"] and f.counts.lost_rotation == 1


def test_a_truncated_file_is_read_again_from_the_start(tmp_path):
    p = tmp_path / "q.log"
    write(p, [bind(i) for i in range(5)], "w")
    f = Follower(p, "bind")
    f.poll()
    write(p, [bind(9)], "w")                                              # copytruncate, then one new line
    assert names(f.poll()) == ["h9.portail.test"] and f.counts.rotations == 1


def test_a_log_overwritten_with_other_content_is_read_from_the_start(tmp_path):
    p = tmp_path / "q.log"
    write(p, [bind(i) for i in range(2)], "w")
    f = Follower(p, "bind")
    f.poll()
    write(p, [bind(i, n=f"new{i}.portail.test") for i in range(4)], "w")  # longer, but another log
    assert names(f.poll()) == [f"new{i}.portail.test" for i in range(4)]


def test_a_fresh_copy_of_the_same_log_is_continued_without_reading_twice(tmp_path):
    p = tmp_path / "q.log"
    write(p, [bind(i) for i in range(3)], "w")
    f = Follower(p, "bind")
    f.poll()
    tmp = tmp_path / "q.log.tmp"
    write(tmp, [bind(i) for i in range(5)], "w")                          # rsync writes a new file and renames it
    tmp.replace(p)
    assert names(f.poll()) == ["h3.portail.test", "h4.portail.test"] and f.counts.rotations == 0


def test_a_missing_file_is_waited_for(tmp_path):
    f = Follower(tmp_path / "not-yet.log", "bind")
    assert f.poll() == []
    write(tmp_path / "not-yet.log", [bind(1)], "w")
    assert names(f.poll()) == ["h1.portail.test"]


def test_the_position_survives_a_restart(tmp_path):
    p = tmp_path / "q.log"
    write(p, [bind(i) for i in range(3)], "w")
    f = Follower(p, "bind")
    f.poll()
    write(p, [bind(3)])
    g = Follower.load(f.state())
    assert names(g.poll()) == ["h3.portail.test"] and g.counts.queries == 4


@pytest.mark.parametrize("kind, line", [
    ("dnsmasq", lambda i: DNSMASQ.format(m=i // 60, s=i % 60, t="A", n=f"h{i}.portail.test", a="192.0.2.11")),
    ("unbound", lambda i: UNBOUND.format(e=1766484900 + i, a="192.0.2.12", n=f"h{i}.portail.test", t="A")),
])
def test_dnsmasq_and_unbound_files_are_followed_too(tmp_path, kind, line):
    p = tmp_path / "q.log"
    write(p, [line(i) for i in range(3)], "w")
    f = Follower(p, kind, year=2026)
    assert len(f.poll()) == 3
    write(p, [line(3)])
    assert names(f.poll()) == ["h3.portail.test"]


def test_read_file_takes_a_last_line_without_newline(tmp_path):
    p = tmp_path / "q.log"
    p.write_text(bind(1) + "\n" + bind(2), encoding="utf-8")
    qs, c = dnslog.read_file(p, "bind")
    assert names(qs) == ["h1.portail.test", "h2.portail.test"] and c.queries == 2


def test_an_unknown_kind_is_refused():
    with pytest.raises(ValueError, match="unknown log kind"):
        dnslog.Parser("powerdns")
