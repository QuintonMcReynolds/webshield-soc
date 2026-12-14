"""Automated incident response playbook for web application attacks.

Flow (NIST SP 800-61 aligned):
  1. Triage      - group alerts by source, dedupe
  2. Enrich      - threat intel, allowlist, network context
  3. Score       - risk score 0-100 from severity, volume, intel, kill-chain stage
  4. Decide      - BLOCK / ESCALATE / MONITOR
  5. Contain     - push block to WAF IP set (never allowlisted ranges)
  6. Record      - open case with evidence + analyst next steps, notify channel
"""

from __future__ import annotations

from collections import defaultdict

from ..detections import SEVERITY_WEIGHT
from ..enrichment import enrich_ip
from .actions import AWSWafBlocker, SlackNotifier, TicketWriter

BLOCK_THRESHOLD = 75
ESCALATE_THRESHOLD = 45

NEXT_STEPS = {
    "exploitation": "Review backend/app logs for the 200/500 responses; check DB audit logs for data access.",
    "sqli": "Confirm parameterized queries on targeted endpoints; review WAF SQLi rule hits.",
    "rce": "Hunt for outbound JNDI/LDAP callbacks in egress/DNS logs; verify patch level.",
    "cmdi": "Inspect host EDR telemetry for spawned shells from the web server process.",
    "traversal": "Verify file-access controls; check whether sensitive files were returned.",
    "bruteforce": "Check for any successful login from this IP; force reset on targeted accounts.",
    "recon": "Treat as precursor activity; watch for follow-on exploitation from the same ASN.",
    "xss": "Validate output encoding / CSP on the affected page.",
    "multi_vector": "Likely automated tooling or hands-on attacker; widen hunt to the /24.",
}


def score(alerts: list[dict], intel: dict) -> int:
    sev = max(SEVERITY_WEIGHT[a["severity"]] for a in alerts)
    breadth = min(15, 5 * (len({a["category"] for a in alerts}) - 1))
    volume = min(10, sum(a["count"] for a in alerts) // 10)
    rep = int(intel["reputation"] * 0.2)  # up to +20
    s = sev + breadth + volume + rep
    if any(a["rule_id"] == "WS-103" for a in alerts):
        s += 15  # possible successful exploitation
    return min(100, s)


def decide(risk: int, intel: dict) -> str:
    if intel["allowlisted"]:
        return "ESCALATE" if risk >= ESCALATE_THRESHOLD else "MONITOR"
    if risk >= BLOCK_THRESHOLD:
        return "BLOCK"
    if risk >= ESCALATE_THRESHOLD:
        return "ESCALATE"
    return "MONITOR"


def run(alerts: list[dict], dry_run: bool = True, out_dir: str = "output/cases",
        waf: AWSWafBlocker | None = None, notifier: SlackNotifier | None = None) -> list[dict]:
    waf = waf or AWSWafBlocker(dry_run=dry_run)
    notifier = notifier or SlackNotifier(dry_run=dry_run)
    tickets = TicketWriter(out_dir)

    grouped = defaultdict(list)
    for a in alerts:
        grouped[a["src_ip"]].append(a)

    cases = []
    for ip, ip_alerts in grouped.items():
        intel = enrich_ip(ip)
        risk = score(ip_alerts, intel)
        decision = decide(risk, intel)
        actions = []

        if decision == "BLOCK":
            actions.append(waf.block(ip))
        if decision in ("BLOCK", "ESCALATE"):
            cats = sorted({a["category"] for a in ip_alerts})
            actions.append(notifier.notify(
                f":rotating_light: [{decision}] {ip} risk={risk} categories={','.join(cats)}"
            ))

        case = {
            "src_ip": ip,
            "risk_score": risk,
            "decision": decision,
            "enrichment": intel,
            "alerts": ip_alerts,
            "actions": actions,
            "next_steps": sorted({NEXT_STEPS[a["category"]] for a in ip_alerts if a["category"] in NEXT_STEPS}),
        }
        if decision != "MONITOR":
            actions.append(tickets.open_case(case))
        cases.append(case)

    return sorted(cases, key=lambda c: -c["risk_score"])
