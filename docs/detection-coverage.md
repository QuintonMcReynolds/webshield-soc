# Detection Coverage

Each threat is covered at more than one layer: **WAF** blocks at the edge, the **SIEM** detects
what got past or was only logged, and the **SOAR playbook** responds.

| ID | Detection | MITRE ATT&CK | WAF (ModSec / AWS) | SIEM (Sigma / Splunk) | Python engine | Unit test |
|---|---|---|---|---|---|---|
| WS-001 | SQL injection | T1190 | CRS 942xxx / `AWSManagedRulesSQLiRuleSet` | `web_sqli.yml` | ✅ | ✅ |
| WS-002 | Cross-site scripting | T1189 | CRS 941xxx / `CommonRuleSet` | `web_xss.yml` | ✅ | ✅ |
| WS-003 | Path traversal / LFI | T1083 | CRS 930xxx / `CommonRuleSet` | `web_path_traversal.yml` | ✅ | ✅ |
| WS-004 | OS command injection | T1059 | CRS 932xxx | WS-104 search | ✅ | ✅ |
| WS-005 | Log4Shell JNDI | T1190 | `1000001` / `KnownBadInputsRuleSet` | `web_log4shell.yml` | ✅ | ✅ |
| WS-006 | Scanner user-agent | T1595.002 | `1000002` / `scanner-user-agents` | `web_scanner_useragent.yml` | ✅ | ✅ |
| WS-007 | Sensitive file probe | T1595.003 | `1000003` | dashboard | ✅ | ✅ |
| WS-101 | Login brute force | T1110.001 | `1000010-12` / `login-rate-limit` | `savedsearches.conf` | ✅ | ✅ |
| WS-102 | Forced browsing | T1595.003 | — | `savedsearches.conf` | ✅ | ✅ |
| WS-103 | Exploit + success response | T1190 | `1000020` (response body) | `savedsearches.conf` | ✅ | ✅ |
| WS-104 | Multi-vector attacker | TA0001 | — | `savedsearches.conf` | ✅ | ✅ |

## Known gaps / roadmap

- POST body inspection in the Python engine (access logs don't contain bodies; use WAF audit logs).
- GraphQL and JSON-body injection detections.
- Bot / credential-stuffing detection across **many** IPs (needs ASN or JA4 fingerprint grouping).
- Auto-expiry of SOAR blocklist entries (documented in runbook, not yet automated).
