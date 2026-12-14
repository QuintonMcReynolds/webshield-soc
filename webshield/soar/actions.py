"""Response actions used by the SOAR playbook.

Each action is safe by default (dry_run=True). Real-world integrations:
  * AWSWafBlocker   -> adds /32 to an AWS WAFv2 IP set referenced by the Web ACL
  * SlackNotifier   -> posts to an incoming webhook (SLACK_WEBHOOK_URL)
  * TicketWriter    -> writes a JSON case + Markdown incident report
                       (swap for ServiceNow / Jira / TheHive in production)
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


class AWSWafBlocker:
    """Add attacker IPs to a WAFv2 IP set (the Web ACL's blocklist rule)."""

    def __init__(self, ip_set_name: str | None = None, ip_set_id: str | None = None,
                 scope: str = "REGIONAL", dry_run: bool = True):
        self.name = ip_set_name or os.getenv("WAF_IP_SET_NAME", "webshield-blocklist")
        self.id = ip_set_id or os.getenv("WAF_IP_SET_ID", "")
        self.scope = scope
        self.dry_run = dry_run
        self.blocked: list[str] = []

    def block(self, ip: str) -> dict:
        cidr = str(ipaddress.ip_network(ip + ("/32" if ":" not in ip else "/128")))
        if self.dry_run:
            self.blocked.append(cidr)
            return {"action": "waf_block", "target": cidr, "status": "dry_run"}

        import boto3  # imported lazily so the project runs without AWS deps

        waf = boto3.client("wafv2")
        current = waf.get_ip_set(Name=self.name, Scope=self.scope, Id=self.id)
        addrs = set(current["IPSet"]["Addresses"])
        if cidr in addrs:
            return {"action": "waf_block", "target": cidr, "status": "already_blocked"}
        addrs.add(cidr)
        waf.update_ip_set(Name=self.name, Scope=self.scope, Id=self.id,
                          Addresses=sorted(addrs), LockToken=current["LockToken"])
        self.blocked.append(cidr)
        return {"action": "waf_block", "target": cidr, "status": "blocked"}


class SlackNotifier:
    def __init__(self, webhook: str | None = None, dry_run: bool = True):
        self.webhook = webhook or os.getenv("SLACK_WEBHOOK_URL")
        self.dry_run = dry_run or not self.webhook
        self.sent: list[str] = []

    def notify(self, text: str) -> dict:
        self.sent.append(text)
        if self.dry_run:
            return {"action": "notify", "target": "#soc-alerts", "status": "dry_run"}
        req = urllib.request.Request(self.webhook, data=json.dumps({"text": text}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5):
            pass
        return {"action": "notify", "target": "#soc-alerts", "status": "sent"}


class TicketWriter:
    def __init__(self, out_dir: str = "output/cases"):
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)

    def open_case(self, case: dict) -> dict:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        case_id = f"IR-{stamp}-{case['src_ip'].replace('.', '-').replace(':', '-')}"
        case["case_id"] = case_id
        (self.out / f"{case_id}.json").write_text(json.dumps(case, indent=2))
        (self.out / f"{case_id}.md").write_text(render_report(case))
        return {"action": "open_case", "target": case_id, "status": "created"}


def render_report(case: dict) -> str:
    intel = case["enrichment"]
    lines = [
        f"# Incident {case['case_id']}",
        "",
        f"**Source IP:** `{case['src_ip']}`  ",
        f"**Risk score:** {case['risk_score']} / 100  ",
        f"**Disposition:** {case['decision']}  ",
        f"**Intel:** reputation {intel['reputation']}, {intel['country']}, {intel['asn_org']} "
        f"({intel['source']})  ",
        f"**MITRE ATT&CK:** {', '.join(sorted({a['mitre'] for a in case['alerts']}))}",
        "",
        "## Alerts",
        "",
        "| Rule | Name | Severity | Count | First seen |",
        "|---|---|---|---|---|",
    ]
    for a in case["alerts"]:
        lines.append(f"| {a['rule_id']} | {a['name']} | {a['severity']} | {a['count']} | {a['first_seen']} |")
    lines += ["", "## Actions taken", ""]
    lines += [f"- {x['action']} → `{x.get('target', '')}` ({x['status']})" for x in case["actions"]]
    lines += ["", "## Evidence (sample)", "", "```"]
    seen = []
    for a in case["alerts"]:
        seen += [e for e in a["evidence"] if e not in seen]
    lines += seen[:6]
    lines += ["```", "", "## Analyst next steps", ""]
    lines += [f"- [ ] {s}" for s in case["next_steps"]]
    return "\n".join(lines) + "\n"
