"""Parse NGINX / Apache 'combined' access logs into normalized events.

Normalized field names follow the Elastic Common Schema (ECS) style so the
same events can be shipped to Splunk, Elastic or Sentinel without remapping.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime
from urllib.parse import unquote_plus

COMBINED_RE = re.compile(
    r'(?P<src_ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<uri>\S+) (?P<proto>[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) '
    r'"(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)"'
)

TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass
class WebEvent:
    timestamp: datetime
    src_ip: str
    method: str
    uri: str
    decoded_uri: str
    path: str
    status: int
    bytes: int
    referrer: str
    user_agent: str
    raw: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


def normalize_uri(uri: str, rounds: int = 3) -> str:
    """URL-decode repeatedly to defeat double/triple encoding evasion."""
    decoded = uri
    for _ in range(rounds):
        nxt = unquote_plus(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


def parse_line(line: str) -> WebEvent | None:
    m = COMBINED_RE.match(line.strip())
    if not m:
        return None
    g = m.groupdict()
    decoded = normalize_uri(g["uri"])
    return WebEvent(
        timestamp=datetime.strptime(g["ts"], TS_FORMAT),
        src_ip=g["src_ip"],
        method=g["method"],
        uri=g["uri"],
        decoded_uri=decoded,
        path=decoded.split("?", 1)[0],
        status=int(g["status"]),
        bytes=0 if g["bytes"] == "-" else int(g["bytes"]),
        referrer=g["referrer"],
        user_agent=g["user_agent"],
        raw=line.rstrip("\n"),
    )


def parse_lines(lines: Iterable[str]) -> Iterator[WebEvent]:
    for line in lines:
        ev = parse_line(line)
        if ev is not None:
            yield ev


def parse_file(path: str) -> list[WebEvent]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return list(parse_lines(fh))
