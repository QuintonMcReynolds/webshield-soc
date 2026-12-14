"""Detection engine: signature rules + time-windowed correlation rules.

Signature rules  -> match a single request (like a WAF / IDS signature).
Correlation rules -> look at behaviour across many requests from one source
                     (like a SIEM correlation search).

Every rule carries a MITRE ATT&CK technique so alerts map cleanly to
SOC reporting and coverage dashboards.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta

from .parser import WebEvent

SEVERITY_WEIGHT = {"low": 10, "medium": 25, "high": 45, "critical": 60}


@dataclass
class Alert:
    rule_id: str
    name: str
    severity: str
    category: str
    mitre: str
    src_ip: str
    first_seen: str
    last_seen: str
    count: int
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


# --------------------------------------------------------------------------
# Signature rules
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SignatureRule:
    rule_id: str
    name: str
    severity: str
    category: str
    mitre: str
    pattern: re.Pattern
    target: str = "decoded_uri"  # field of WebEvent to inspect


SIGNATURES: list[SignatureRule] = [
    SignatureRule(
        "WS-001", "SQL injection attempt", "high", "sqli", "T1190",
        re.compile(
            r"(\bunion\b[\s\S]{0,40}\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"
            r"|'\s*(or|and)\s+'[^']*'\s*=\s*'|\bsleep\s*\(\s*\d+\s*\)|benchmark\s*\("
            r"|information_schema|\bwaitfor\s+delay\b|;\s*drop\s+table|--\s*$|'\s*--)",
            re.I,
        ),
    ),
    SignatureRule(
        "WS-002", "Cross-site scripting attempt", "medium", "xss", "T1189",
        re.compile(
            r"(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus)\s*=|<\s*(img|svg|iframe)\b"
            r"|document\.cookie|alert\s*\()",
            re.I,
        ),
    ),
    SignatureRule(
        "WS-003", "Path traversal / LFI attempt", "high", "traversal", "T1083",
        re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|/proc/self/environ)", re.I),
    ),
    SignatureRule(
        "WS-004", "OS command injection attempt", "critical", "cmdi", "T1059",
        re.compile(r"(;|\||`|\$\()\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b", re.I),
    ),
    SignatureRule(
        "WS-005", "Log4Shell (CVE-2021-44228) JNDI injection", "critical", "rce", "T1190",
        re.compile(r"\$\{\s*(jndi|\$\{lower:j\}|\$\{::-j\})", re.I),
        target="raw",  # often hidden in headers such as User-Agent
    ),
    SignatureRule(
        "WS-006", "Known vulnerability scanner user-agent", "medium", "recon", "T1595.002",
        re.compile(r"(nikto|sqlmap|nmap|masscan|acunetix|nessus|wpscan|dirbuster|gobuster|ffuf|zgrab|nuclei)", re.I),
        target="user_agent",
    ),
    SignatureRule(
        "WS-007", "Sensitive file / admin panel probe", "low", "recon", "T1595.003",
        re.compile(r"(/\.env|/\.git/|/wp-admin|/phpmyadmin|/server-status|/\.aws/credentials|/backup\.(zip|sql|tar))", re.I),
        target="path",
    ),
]


def run_signatures(events: list[WebEvent]) -> list[Alert]:
    """Aggregate signature hits per (rule, src_ip) to avoid alert floods."""
    buckets: dict[tuple[str, str], list[WebEvent]] = defaultdict(list)
    rules = {r.rule_id: r for r in SIGNATURES}
    for ev in events:
        for rule in SIGNATURES:
            if rule.pattern.search(getattr(ev, rule.target)):
                buckets[(rule.rule_id, ev.src_ip)].append(ev)

    alerts = []
    for (rid, ip), evs in buckets.items():
        r = rules[rid]
        alerts.append(_make_alert(rid, r.name, r.severity, r.category, r.mitre, ip, evs))
    return alerts


# --------------------------------------------------------------------------
# Correlation rules
# --------------------------------------------------------------------------
def _sliding_window(events: list[WebEvent], window: timedelta, threshold: int,
                    key: Callable[[WebEvent], object] | None = None) -> list[WebEvent] | None:
    """Return the first window of events (sorted) that meets the threshold.

    If `key` is given, the threshold counts *distinct* key values in the window.
    """
    evs = sorted(events, key=lambda e: e.timestamp)
    start = 0
    for end in range(len(evs)):
        while evs[end].timestamp - evs[start].timestamp > window:
            start += 1
        win = evs[start:end + 1]
        size = len({key(e) for e in win}) if key else len(win)
        if size >= threshold:
            # extend to include everything in the burst for evidence/count
            tail = [e for e in evs[end + 1:] if e.timestamp - evs[start].timestamp <= window]
            return win + tail
    return None


def corr_bruteforce(events, window=timedelta(seconds=60), threshold=10) -> list[Alert]:
    """WS-101: many failed logins from one IP in a short window."""
    by_ip = defaultdict(list)
    for e in events:
        if e.method == "POST" and re.search(r"login|signin|auth", e.path, re.I) and e.status in (401, 403):
            by_ip[e.src_ip].append(e)
    out = []
    for ip, evs in by_ip.items():
        hit = _sliding_window(evs, window, threshold)
        if hit:
            out.append(_make_alert("WS-101", "Credential brute force against login endpoint",
                                   "high", "bruteforce", "T1110.001", ip, hit))
    return out


def corr_forced_browsing(events, window=timedelta(seconds=60), threshold=20) -> list[Alert]:
    """WS-102: many distinct 404 paths from one IP = directory/content discovery."""
    by_ip = defaultdict(list)
    for e in events:
        if e.status == 404:
            by_ip[e.src_ip].append(e)
    out = []
    for ip, evs in by_ip.items():
        hit = _sliding_window(evs, window, threshold, key=lambda e: e.path)
        if hit:
            out.append(_make_alert("WS-102", "Forced browsing / content discovery",
                                   "medium", "recon", "T1595.003", ip, hit))
    return out


def corr_attack_then_success(events, sig_alerts: list[Alert]) -> list[Alert]:
    """WS-103: an exploit-class signature returned 200 or 500 -> possible compromise.

    A 200 with a large body after SQLi/traversal can mean data came back; a 500
    can mean the payload reached the backend. Both deserve analyst attention.
    """
    exploit_cats = {"sqli", "traversal", "cmdi", "rce"}
    attackers = {a.src_ip for a in sig_alerts if a.category in exploit_cats}
    sig_by_cat = [r for r in SIGNATURES if r.category in exploit_cats]
    out = []
    for ip in attackers:
        hits = [
            e for e in events
            if e.src_ip == ip and (e.status == 500 or (e.status == 200 and e.bytes > 2000))
            and any(r.pattern.search(getattr(e, r.target)) for r in sig_by_cat)
        ]
        if hits:
            out.append(_make_alert("WS-103", "Exploit attempt received success/error response (possible compromise)",
                                   "critical", "exploitation", "T1190", ip, hits))
    return out


def corr_multi_vector(sig_alerts: list[Alert], threshold=3) -> list[Alert]:
    """WS-104: one IP triggering >= N distinct attack categories = hands-on attacker / tool."""
    cats = defaultdict(set)
    first, last, total = {}, {}, defaultdict(int)
    for a in sig_alerts:
        cats[a.src_ip].add(a.category)
        first[a.src_ip] = min(first.get(a.src_ip, a.first_seen), a.first_seen)
        last[a.src_ip] = max(last.get(a.src_ip, a.last_seen), a.last_seen)
        total[a.src_ip] += a.count
    out = []
    for ip, c in cats.items():
        if len(c) >= threshold:
            out.append(Alert("WS-104", "Multi-vector web attack from single source", "high",
                             "multi_vector", "TA0001", ip, first[ip], last[ip], total[ip],
                             [f"categories: {', '.join(sorted(c))}"]))
    return out


# --------------------------------------------------------------------------
def _make_alert(rid, name, sev, cat, mitre, ip, evs: list[WebEvent], max_evidence=5) -> Alert:
    evs = sorted(evs, key=lambda e: e.timestamp)
    return Alert(
        rule_id=rid, name=name, severity=sev, category=cat, mitre=mitre, src_ip=ip,
        first_seen=evs[0].timestamp.isoformat(), last_seen=evs[-1].timestamp.isoformat(),
        count=len(evs), evidence=[e.raw for e in evs[:max_evidence]],
    )


def detect(events: list[WebEvent]) -> list[Alert]:
    sig = run_signatures(events)
    corr = (
        corr_bruteforce(events)
        + corr_forced_browsing(events)
        + corr_attack_then_success(events, sig)
        + corr_multi_vector(sig)
    )
    alerts = sig + corr
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(alerts, key=lambda a: (order[a.severity], a.src_ip, a.rule_id))
