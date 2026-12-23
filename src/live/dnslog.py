"""Read a COPY of a central DNS server's query log: BIND, dnsmasq or Unbound.

From each query line only four things are kept: the time, the client address, the queried name and the
query type. Answers, response codes, flags and payloads are never read into the result. The client
address is a label to group the queries of one PC; it is never given to a model.

A `Follower` reads a growing file as a copy job or the server appends to it. It survives log rotation:
a file renamed away (BIND `versions`, logrotate) is finished from its rotated sibling when one is next
to it, a file truncated in place (copytruncate) or replaced by another one is read again from the start,
and a fresh copy of the same log (rsync, scp) is continued where it was. A line that cannot be read is
counted, never raised: a cut line, bad bytes, an impossible date or address.

    lines = Follower(path, "bind").poll()     # -> [Query(ts, client, name, qtype), ...]
"""
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from src.data.build_tu_events import normalise

KINDS = ("bind", "dnsmasq", "unbound")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
HEAD = 256                                   # bytes that fingerprint a file, to tell a new copy from a new log
MAX_LINE = 4096                              # a longer "line" is not a query line

ADDR = r"([0-9A-Fa-f:.]+(?:%\w+)?)"
# BIND 9: "23-Dec-2026 10:15:02.123 [queries: info: ]client @0x7f.. 10.0.0.5#40211 (www.x.test): [view v: ]query: www.x.test IN A +E(0)K (10.0.0.2)"
BIND_TIME = (r"^(?:(\d{1,2})-(\w{3})-(\d{4}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?"
             r"|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s")
BIND_QUERY = (r"client (?:@0x[0-9a-fA-F]+ )?" + ADDR + r"#\d+(?: \([^)]*\))?:(?: view [^:]+:)? query: "
              r"(\S+) (\S+) (\S+)")
BIND_CLIENT = r"client (?:@0x[0-9a-fA-F]+ )?" + ADDR + r"#\d+"
# dnsmasq --log-queries: "Dec 23 10:15:02 [host ]dnsmasq[612]: [1 10.0.0.5/40211 ]query[A] www.x.test from 10.0.0.5"
SYSLOG_TIME = r"^(\w{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\s"
DNSMASQ = r"\sdnsmasq(?:\[\d+\])?: "
DNSMASQ_QUERY = r"\squery\[(\w+)\] (\S+) from " + ADDR + r"\s*$"
# Unbound log-queries: "[1766484902] unbound[812:0] info: 10.0.0.5 www.x.test. A IN"  (or an ascii time first)
UNBOUND = r"\sunbound\[\d+:\d+\] (\w+): "
UNBOUND_EPOCH = r"^\[(\d{9,11})(?:\.\d+)?\]\s"
UNBOUND_QUERY = r"\sinfo: " + ADDR + r" (\S+) (\S+) (\S+)\s*$"


@dataclass(frozen=True)
class Query:
    ts: float
    client: str
    name: str
    qtype: str


@dataclass
class Counts:
    lines: int = 0          # complete lines seen
    queries: int = 0        # query lines kept
    other: int = 0          # well-formed lines of the server that are not a query (replies, startup, ...)
    unreadable: int = 0     # lines that could not be read: cut, bad bytes, bad time, bad address, unknown shape
    rotations: int = 0      # times the file was rotated, truncated or replaced by another log
    lost_rotation: int = 0  # rotations where the rest of the old file could not be found (some queries may be missing)


class Parser:
    """One line of one server's query log -> a Query, "other" or None (unreadable). `tz` is the zone the
    server writes its local times in (BIND and dnsmasq write local time; Unbound's epoch is UTC)."""

    def __init__(self, kind, tz="UTC", year=None, now=None):
        if kind not in KINDS:
            raise ValueError(f"unknown log kind {kind!r}; one of {', '.join(KINDS)}")
        self.kind, self.tz = kind, ZoneInfo(tz)
        self.now = now or datetime.now(timezone.utc).timestamp()
        self.year = year

    def __call__(self, line):
        return getattr(self, self.kind)(line)

    def _local(self, y, mon, d, hh, mm, ss, frac=None):
        sec = int(ss) + (float("0." + frac) if frac else 0.0)
        return datetime(int(y), MONTHS[mon], int(d), int(hh), int(mm), tzinfo=self.tz).timestamp() + sec

    def _syslog_time(self, m):
        """A syslog time has no year: the given one, else the year that does not put the line in the future."""
        mon, d, hh, mm, ss = m.groups()
        if self.year:
            return self._local(self.year, mon, d, hh, mm, ss)
        y = datetime.fromtimestamp(self.now, self.tz).year
        t = self._local(y, mon, d, hh, mm, ss)
        return self._local(y - 1, mon, d, hh, mm, ss) if t > self.now + 86400 else t

    @staticmethod
    def _address(a):
        return str(ipaddress.ip_address(a.split("%")[0]))

    @staticmethod
    def _query(ts, client, name, qtype):
        n = normalise(name)
        if not n or not re.fullmatch(r"[A-Za-z0-9-]{1,16}", qtype):
            return None
        return Query(float(ts), client, n, qtype.upper())

    def bind(self, line):
        t = re.match(BIND_TIME, line)
        if not t:
            return None
        q = re.search(BIND_QUERY, line[t.end():])
        if not q:
            rest = line[t.end():]
            if " query: " in rest or (" client " in f" {rest}" and not re.search(BIND_CLIENT, rest)):
                return None                                  # a query line cut short or garbled
            return "other"                                   # a dated BIND line that is not a query
        d, mon, y, hh, mm, ss, frac, iso = t.groups()
        if iso:
            when = datetime.fromisoformat(iso.replace("Z", "+00:00"))
            ts = (when if when.tzinfo else when.replace(tzinfo=self.tz)).timestamp()
        else:
            ts = self._local(y, mon, d, hh, mm, ss, frac)
        addr, name, klass, qtype = q.groups()
        if klass.upper() not in ("IN", "CH", "HS", "ANY") and qtype.upper() in ("IN", "CH", "HS"):
            klass, qtype = qtype, klass                       # some versions print "name A IN"
        return self._query(ts, self._address(addr), name, qtype)

    def dnsmasq(self, line):
        t = re.match(SYSLOG_TIME, line)
        if not t or not re.search(DNSMASQ, line):
            return None
        q = re.search(DNSMASQ_QUERY, line)
        if not q:
            return "other"                                   # reply, forwarded, cached, config ...
        qtype, name, addr = q.groups()
        return self._query(self._syslog_time(t), self._address(addr), name, qtype)

    def unbound(self, line):
        u = re.search(UNBOUND, line)
        if not u:
            return None
        e = re.match(UNBOUND_EPOCH, line)
        t = None if e else re.match(SYSLOG_TIME, line)
        if not e and not t:
            return None
        q = re.search(UNBOUND_QUERY, line) if u.group(1) == "info" else None
        if not q:
            return "other"                                   # a reply line (more fields), a notice, ...
        addr, name, qtype, klass = q.groups()
        if klass.upper() not in ("IN", "CH", "HS", "ANY"):
            return "other"
        ts = float(e.group(1)) if e else self._syslog_time(t)
        return self._query(ts, self._address(addr), name.rstrip(".") or ".", qtype)


def parse_line(parser, raw, counts):
    """One raw line (bytes, without the newline) -> a Query or None; updates the counts and never raises."""
    counts.lines += 1
    try:
        if len(raw) > MAX_LINE:
            raise ValueError("too long")
        got = parser(raw.decode("utf-8").rstrip("\r"))
    except (UnicodeDecodeError, ValueError, KeyError, OverflowError, OSError):
        got = None                                           # bad bytes, impossible date, bad address
    if isinstance(got, Query):
        counts.queries += 1
        return got
    if got == "other":
        counts.other += 1
    elif raw.strip():
        counts.unreadable += 1
    else:
        counts.lines -= 1                                    # an empty line is not a line
    return None


def _stat(p):
    try:
        return p.stat()
    except OSError:
        return None


def _head(p, n=HEAD):
    try:
        with open(p, "rb") as h:
            return h.read(n)
    except OSError:
        return None


@dataclass
class Follower:
    """Follows one log file. `state()` / `Follower.load(...)` keep the position across restarts."""
    path: Path
    kind: str = "bind"
    tz: str = "UTC"
    year: int | None = None
    pos: int = 0
    ident: tuple | None = None
    head: bytes = b""
    tail: bytes = b""
    counts: Counts = field(default_factory=Counts)

    def __post_init__(self):
        self.path = Path(self.path)
        self.parse = Parser(self.kind, self.tz, self.year)

    # ---------------------------------------------------------------- reading
    def _lines(self, p, start):
        try:
            with open(p, "rb") as h:
                h.seek(start)
                data = h.read()
        except OSError:
            return [], start
        end = start + len(data)
        data = self.tail + data
        cut = data.rfind(b"\n")
        if cut < 0:
            self.tail = data
            return [], end
        self.tail = data[cut + 1:]
        return [q for raw in data[:cut].split(b"\n") if (q := parse_line(self.parse, raw, self.counts))], end

    def _end_tail(self):
        """The file ended: its last line had no newline. Read it as it is."""
        raw, self.tail = self.tail, b""
        q = parse_line(self.parse, raw, self.counts) if raw.strip() else None
        return [q] if q else []

    def _rotated(self):
        """The old file under its rotated name: a sibling with the identity we were reading."""
        for p in sorted(self.path.parent.glob(self.path.name + "?*")):
            st = _stat(p)
            if st is not None and (st.st_dev, st.st_ino) == self.ident and st.st_ino:
                return p
        return None

    def poll(self):
        """New queries since the last poll, oldest first."""
        st = _stat(self.path)
        if st is None:
            return []                                        # no file yet, or the copy is being replaced
        ident = (st.st_dev, st.st_ino)
        out = []
        if self.pos:
            same_file = ident == self.ident or not st.st_ino
            head = _head(self.path, len(self.head)) if self.head else b""
            same_start = head == self.head
            if not same_start or st.st_size < self.pos:
                # another log under this name: the old one was renamed away, truncated or overwritten
                self.counts.rotations += 1
                old = None if same_file else self._rotated()
                if old is not None:
                    more, _ = self._lines(old, self.pos)     # finish the old file under its rotated name
                    out += more
                elif not same_file:
                    self.counts.lost_rotation += 1           # renamed away and not found: its last lines are missing
                out += self._end_tail()
                self.pos, self.head = 0, b""
            # else: the same log, maybe a fresh copy of it (a new identity, the same first bytes): go on
        self.ident = ident
        if not self.pos:
            self.head = (_head(self.path) or b"")
        more, self.pos = self._lines(self.path, self.pos)
        if len(self.head) < HEAD:
            self.head = _head(self.path) or self.head
        return out + more

    # ---------------------------------------------------------------- saved state
    def state(self):
        return {"path": str(self.path), "kind": self.kind, "tz": self.tz, "year": self.year, "pos": self.pos,
                "ident": list(self.ident) if self.ident else None, "head": self.head.hex(), "tail": self.tail.hex(),
                "counts": vars(self.counts)}

    @classmethod
    def load(cls, s):
        f = cls(Path(s["path"]), s["kind"], s.get("tz", "UTC"), s.get("year"), s["pos"],
                tuple(s["ident"]) if s.get("ident") else None, bytes.fromhex(s.get("head", "")),
                bytes.fromhex(s.get("tail", "")))
        f.counts = Counts(**s.get("counts", {}))
        return f


def read_file(path, kind, tz="UTC", year=None):
    """A whole log file at once: (queries, counts). For tests and for a one-off look at a copied log."""
    f = Follower(Path(path), kind, tz, year)
    out = f.poll()
    out += f._end_tail()
    return out, f.counts
