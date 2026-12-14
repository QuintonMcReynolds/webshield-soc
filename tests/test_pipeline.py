import json

import pytest

from webshield.detections import detect, run_signatures
from webshield.enrichment import enrich_ip, is_allowlisted
from webshield.parser import normalize_uri, parse_line, parse_lines
from webshield.simulate import generate
from webshield.soar import playbook
from webshield.soar.actions import AWSWafBlocker, SlackNotifier

LINE = ('203.0.113.10 - - [01/Dec/2026:14:05:00 +0000] "GET /search?q=%2527%2520OR%25201%253D1-- HTTP/1.1" '
        '403 250 "-" "sqlmap/1.8"')


@pytest.fixture(scope="module")
def events():
    return list(parse_lines(generate(seed=7).splitlines()))


@pytest.fixture(scope="module")
def alerts(events):
    return detect(events)


def by(alerts, rule, ip=None):
    return [a for a in alerts if a.rule_id == rule and (ip is None or a.src_ip == ip)]


# --- parser -----------------------------------------------------------------
def test_parse_combined_line():
    ev = parse_line(LINE)
    assert ev.src_ip == "203.0.113.10" and ev.status == 403 and ev.method == "GET"


def test_double_encoding_is_decoded():
    assert normalize_uri("%2527%2520OR%25201%253D1") == "' OR 1=1"


def test_garbage_line_ignored():
    assert parse_line("not a log line") is None


# --- signatures -------------------------------------------------------------
def test_double_encoded_sqli_detected():
    hits = run_signatures([parse_line(LINE)])
    assert {a.rule_id for a in hits} >= {"WS-001", "WS-006"}


def test_benign_traffic_produces_no_signature_hits(events):
    benign = [e for e in events if e.src_ip.startswith("198.51.100.")]
    assert run_signatures(benign) == []


def test_log4shell_in_user_agent(alerts):
    assert by(alerts, "WS-005", "192.0.2.200")


# --- correlations -----------------------------------------------------------
def test_bruteforce_correlation(alerts):
    a = by(alerts, "WS-101")
    assert [x.src_ip for x in a] == ["203.0.113.50"]  # normal users' failed logins don't trigger


def test_forced_browsing(alerts):
    assert by(alerts, "WS-102", "192.0.2.77")


def test_attack_then_success(alerts):
    assert {a.src_ip for a in by(alerts, "WS-103")} == {"203.0.113.10", "192.0.2.200"}


def test_multi_vector(alerts):
    assert by(alerts, "WS-104", "192.0.2.200")


# --- enrichment / SOAR --------------------------------------------------------
def test_allowlist():
    assert is_allowlisted("10.20.0.5") and not is_allowlisted("203.0.113.10")


def test_local_intel():
    assert enrich_ip("192.0.2.200")["reputation"] == 100


def test_playbook_decisions(alerts, tmp_path):
    waf = AWSWafBlocker(dry_run=True)
    cases = playbook.run([a.to_dict() for a in alerts], out_dir=str(tmp_path), waf=waf,
                         notifier=SlackNotifier(dry_run=True))
    decision = {c["src_ip"]: c["decision"] for c in cases}
    assert decision["192.0.2.200"] == "BLOCK"
    assert decision["203.0.113.10"] == "BLOCK"
    assert decision["10.20.0.5"] != "BLOCK"           # never block internal scanners
    assert "10.20.0.5/32" not in waf.blocked
    assert len(list(tmp_path.glob("IR-*.md"))) == sum(c["decision"] != "MONITOR" for c in cases)


def test_case_json_is_valid(alerts, tmp_path):
    playbook.run([a.to_dict() for a in alerts], out_dir=str(tmp_path))
    for f in tmp_path.glob("IR-*.json"):
        case = json.loads(f.read_text())
        assert case["risk_score"] <= 100 and case["alerts"]
