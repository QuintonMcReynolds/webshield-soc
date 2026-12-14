"""Alert enrichment: threat intel reputation, network context, allowlisting.

Offline by default (reads data/threat_intel.csv) so the project runs anywhere.
If ABUSEIPDB_API_KEY is set, live reputation is pulled from AbuseIPDB.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import urllib.request
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Never auto-block these. Extend via WEBSHIELD_ALLOWLIST="1.2.3.4,10.0.0.0/8".
DEFAULT_ALLOWLIST = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]


@lru_cache(maxsize=1)
def _load_local_intel(path: str | None = None) -> dict[str, dict]:
    p = Path(path) if path else DATA_DIR / "threat_intel.csv"
    if not p.exists():
        return {}
    with open(p, newline="", encoding="utf-8") as fh:
        return {row["ip"]: row for row in csv.DictReader(fh)}


def _abuseipdb_lookup(ip: str, key: str) -> dict | None:
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
        headers={"Key": key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            d = json.load(resp)["data"]
        return {
            "reputation": int(d.get("abuseConfidenceScore", 0)),
            "country": d.get("countryCode") or "??",
            "asn_org": d.get("isp") or "unknown",
            "tags": d.get("usageType") or "",
            "source": "abuseipdb",
        }
    except Exception:
        return None


def allowlist() -> list[ipaddress._BaseNetwork]:
    extra = [x.strip() for x in os.getenv("WEBSHIELD_ALLOWLIST", "").split(",") if x.strip()]
    return [ipaddress.ip_network(n, strict=False) for n in DEFAULT_ALLOWLIST + extra]


def is_allowlisted(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in allowlist())


def enrich_ip(ip: str) -> dict:
    ctx = {"ip": ip, "allowlisted": is_allowlisted(ip), "reputation": 0,
           "country": "??", "asn_org": "unknown", "tags": "", "source": "none"}

    key = os.getenv("ABUSEIPDB_API_KEY")
    live = _abuseipdb_lookup(ip, key) if key else None
    if live:
        ctx.update(live)
        return ctx

    local = _load_local_intel().get(ip)
    if local:
        ctx.update({
            "reputation": int(local.get("reputation", 0)),
            "country": local.get("country", "??"),
            "asn_org": local.get("asn_org", "unknown"),
            "tags": local.get("tags", ""),
            "source": "local_feed",
        })
    return ctx
