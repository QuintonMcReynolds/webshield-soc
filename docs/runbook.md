# Incident Response Runbook — Web Application Attacks

Aligned to **NIST SP 800-61** phases. The automated playbook (`webshield/soar/playbook.py`)
handles steps marked 🤖; analysts own everything else.

## Severity & disposition matrix

| Risk score | Disposition | Automated action | Analyst SLA |
|---|---|---|---|
| ≥ 75 | **BLOCK** | 🤖 Add /32 to WAF blocklist, notify #soc-alerts, open case | Review within 1 h |
| 45 – 74 | **ESCALATE** | 🤖 Notify + open case (no block) | Review within 4 h |
| < 45 | **MONITOR** | Logged only | Weekly trend review |

Risk = highest alert severity + attack breadth + volume + threat-intel reputation,
+15 if an exploit attempt got a 200/500 response (WS-103). Capped at 100.

**Guardrail:** internal/allowlisted ranges (`10/8`, `172.16/12`, `192.168/16`, plus
`WEBSHIELD_ALLOWLIST`) are **never auto-blocked** — at most escalated.

## 1. Detection & analysis

1. 🤖 Alert fires (SIEM correlation or WAF event). Alerts are grouped per source IP.
2. 🤖 Enrich: threat intel reputation, ASN, country, allowlist status.
3. Analyst validates:
   - Is this a true positive? Check the raw evidence in the case file.
   - Is the source an authorized scanner or pentest? (check change calendar)
   - **Did it succeed?** Look at status codes and response sizes. A `200` with a
     large body on a SQLi request, or a `500` on a command injection, is a red flag.

## 2. Containment

| Attack | Short-term containment | Who |
|---|---|---|
| Any, score ≥ 75 | WAF IP-set block | 🤖 |
| Brute force | WAF rate limit already active; lock targeted accounts if any 200 on login | Analyst |
| Successful SQLi | Virtual patch the parameter (ModSec rule / WAF custom rule); rotate DB creds | Analyst + App team |
| Log4Shell / RCE | Isolate host via EDR; block egress LDAP/RMI (389, 1389, 1099) | Analyst + Infra |
| Distributed attack (many IPs) | Geo/ASN rule or managed IP reputation group instead of per-IP blocks | Analyst |

## 3. Eradication & recovery

- Patch or fix the vulnerable code path; keep the virtual patch until the fix ships.
- Hunt for persistence: new admin users, web shells (`find /var/www -newer <ts> -name '*.php'`), cron jobs.
- Rotate any credentials or keys that may have been exposed.
- Remove temporary IP blocks after **30 days** unless the IP is re-observed (prevents blocklist bloat).

## 4. Post-incident

- Was it detected by WAF, SIEM, or both? Did the WAF block it before the SIEM fired?
- Any false positives? Tune with the **narrowest** exclusion possible (see rule `1000100`).
- New detection needed? Add a Sigma rule + unit test, then deploy through CI.
- Update the coverage table in `docs/detection-coverage.md`.
