# WebShield SOC

**Web application attack detection, WAF hardening, and automated incident response — end to end.**

[![ci](https://github.com/QuintonMcReynolds/webshield-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/QuintonMcReynolds/webshield-soc/actions/workflows/ci.yml)
[![docker](https://github.com/QuintonMcReynolds/webshield-soc/actions/workflows/docker.yml/badge.svg)](https://github.com/QuintonMcReynolds/webshield-soc/actions/workflows/docker.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

WebShield takes a web attack from the first malicious request through to containment and a written case file:

1. **WAF rules** block known-bad traffic at the edge (ModSecurity + OWASP CRS, and AWS WAFv2 in Terraform).
2. **SIEM content** catches what got through: Sigma rules, Splunk correlation searches, and a dashboard.
3. **SOAR playbook** enriches each attacker, scores the risk, pushes blocks back to the WAF, notifies the SOC, and opens a case with evidence and next steps.

Everything runs locally with **no external dependencies**. A built-in simulator creates realistic attack traffic, so you can demo the whole pipeline in about 10 seconds.

---

## Architecture

```mermaid
flowchart LR
    A[Internet traffic] --> W[WAF<br/>ModSecurity + CRS / AWS WAFv2]
    W -->|allowed| APP[Web app]
    W -- WAF + access logs --> S[SIEM<br/>Sigma / Splunk correlations]
    S -- alerts --> P[SOAR playbook]
    P --> E[Enrich<br/>threat intel, ASN, allowlist]
    E --> R{Risk score}
    R -->|>= 75| B[Block IP in WAF IP set]
    R -->|45-74| X[Escalate to analyst]
    R -->|< 45| M[Monitor]
    B --> C[Case file + Slack]
    X --> C
    B -. feedback .-> W
```

## Quick start

```bash
git clone https://github.com/QuintonMcReynolds/webshield-soc.git
cd webshield-soc
pip install -r requirements-dev.txt   # only pytest + ruff; runtime is stdlib-only
make demo
```

Example output:

```
[+] parsed 517 events, 16 alerts

SEVERITY   RULE    SOURCE IP       COUNT  NAME
critical   WS-004  192.0.2.200         2  OS command injection attempt
critical   WS-005  192.0.2.200         1  Log4Shell (CVE-2021-44228) JNDI injection
critical   WS-103  192.0.2.200         2  Exploit attempt received success/error response (possible compromise)
critical   WS-103  203.0.113.10        1  Exploit attempt received success/error response (possible compromise)
high       WS-001  203.0.113.10       15  SQL injection attempt
high       WS-101  203.0.113.50       40  Credential brute force against login endpoint
medium     WS-102  192.0.2.77         25  Forced browsing / content discovery
...

[+] SOAR playbook (DRY RUN) - 6 sources triaged

DECISION  RISK  SOURCE IP       INTEL  ACTIONS
BLOCK      100  192.0.2.200       100  waf_block, notify, open_case
BLOCK      100  203.0.113.10       92  waf_block, notify, open_case
ESCALATE    67  192.0.2.77         55  notify, open_case
ESCALATE    64  203.0.113.50       78  notify, open_case
MONITOR     29  203.0.113.25       20  -
MONITOR     25  10.20.0.5           0  -        <- internal scanner: never auto-blocked
```

Each case is written to `output/cases/` as JSON (for ticketing APIs) and Markdown (for people).

## What's inside

| Path | What it does |
|---|---|
| `webshield/parser.py` | Parses NGINX/Apache combined logs. Decodes URLs repeatedly to defeat double-encoding evasion. |
| `webshield/detections.py` | 7 signature rules and 4 time-windowed correlation rules, each mapped to MITRE ATT&CK. |
| `webshield/enrichment.py` | Threat-intel lookup (local feed, or live AbuseIPDB if `ABUSEIPDB_API_KEY` is set) and allowlisting. |
| `webshield/soar/` | Risk scoring, decision logic, and response actions: AWS WAF IP-set block, Slack, case files. |
| `webshield/simulate.py` | Seeded traffic generator: benign users plus 6 attack scenarios. |
| `waf/modsecurity/` | Custom ModSecurity rules: Log4Shell virtual patch, scanner blocking, login rate limiting, response-body leak guard, and a targeted false-positive tuning example. |
| `waf/aws-waf/` | Terraform for an AWS WAFv2 Web ACL: managed rule groups, rate-based rule, regex pattern set, SOAR blocklist IP set, and logging. |
| `siem/sigma/` | 5 vendor-neutral Sigma rules (CI converts them to Splunk SPL). |
| `siem/splunk/` | Correlation searches (`savedsearches.conf`), a threat-intel lookup, and a SimpleXML dashboard. |
| `lab/` | Optional Docker lab: OWASP Juice Shop behind ModSecurity + CRS, plus a local-only attack script. |
| `docs/runbook.md` | NIST 800-61 incident response runbook for web attacks. |
| `docs/detection-coverage.md` | Coverage matrix across the WAF, SIEM, and code layers, plus known gaps. |

## Detections

| ID | Type | Detection | ATT&CK |
|---|---|---|---|
| WS-001 | Signature | SQL injection | T1190 |
| WS-002 | Signature | Cross-site scripting | T1189 |
| WS-003 | Signature | Path traversal / LFI | T1083 |
| WS-004 | Signature | OS command injection | T1059 |
| WS-005 | Signature | Log4Shell JNDI (URI or headers) | T1190 |
| WS-006 | Signature | Offensive scanner user-agent | T1595.002 |
| WS-007 | Signature | Sensitive file / admin panel probe | T1595.003 |
| WS-101 | Correlation | ≥10 failed logins from one IP in 60 s | T1110.001 |
| WS-102 | Correlation | ≥20 distinct 404 paths from one IP in 60 s | T1595.003 |
| WS-103 | Correlation | Exploit payload that got a 200 (large body) or 500 back | T1190 |
| WS-104 | Correlation | One IP using ≥3 attack categories | TA0001 |

## Design decisions

- **Defense in depth, with shared IDs.** The same `WS-xxx` ID shows up as a ModSecurity tag, a Sigma rule, a Splunk search, and a Python rule, so WAF blocks and SIEM alerts can be correlated.
- **Did it work?** Most web-attack alerts are noise. WS-103 looks for whether a payload actually got a success or error response back. That's the question an analyst needs answered first.
- **Safe automation.** Every action is a dry run unless you pass `--live`. Allowlisted ranges are never blocked. Terraform ignores changes to the IP set, so `terraform apply` won't wipe blocks added by the SOAR playbook.
- **Tune carefully, then re-test.** The lab caught an early tuning rule that disabled SQLi detection on Juice Shop's search box and let `' OR 1=1--` reach the database. It was removed; every exclusion now has to pass the attack suite first (see `waf/modsecurity/webshield-custom.conf`).

## Going live

```bash
# 1. Deploy the WAF
cd waf/aws-waf && terraform init && terraform apply -var alb_arn=arn:aws:elasticloadbalancing:...

# 2. Point the playbook at the IP set Terraform created
export WAF_IP_SET_NAME=$(terraform output -raw blocklist_ip_set_name)
export WAF_IP_SET_ID=$(terraform output -raw blocklist_ip_set_id)
export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...   # optional
export ABUSEIPDB_API_KEY=...                                      # optional
pip install boto3

# 3. Respond for real
python -m webshield run -i /var/log/nginx/access.log --live
```

**Docker lab** (optional, local only):

```bash
make lab-up && make lab-attack
docker compose -f lab/docker-compose.yml logs --no-log-prefix waf > lab-access.log
python -m webshield run -i lab-access.log
```

## Docker

Every push to `main` builds the image on free GitHub-hosted runners (`.github/workflows/docker.yml`). The unit tests run inside the build first. Then a multi-arch (amd64 + arm64) image is published to GitHub Container Registry with an SBOM and provenance, and the published image is smoke-tested.

```bash
docker run --rm ghcr.io/quintonmcreynolds/webshield-soc:latest                     # full demo
docker run --rm -v /var/log/nginx:/logs:ro ghcr.io/quintonmcreynolds/webshield-soc \
  run -i /logs/access.log                                                          # your own logs
```

To also mirror to Docker Hub, set the repo variable `DOCKER_ACCOUNT` and the secret `DOCKER_ACCESS_TOKEN`.

## Testing

```bash
make test   # 14 unit tests: parser, signatures, correlations, enrichment, playbook guardrails
make lint
```

CI (GitHub Actions) runs lint and tests on Python 3.10 and 3.12, an end-to-end demo, Sigma-to-SPL conversion, and `terraform validate`.

## Roadmap

- POST body and JSON/GraphQL inspection using WAF audit logs
- Auto-expiry of SOAR blocks after 30 days
- Elastic (KQL / EQL) and Microsoft Sentinel (KQL) versions of the correlations
- Distributed credential-stuffing detection by ASN / JA4 fingerprint

---

*All IPs in this repo come from the RFC 5737 documentation ranges. Run the attack script only against systems you own.*
