"""WebShield CLI.

  python -m webshield simulate -o data/sample_access.log
  python -m webshield detect   -i data/sample_access.log -o output/alerts.json
  python -m webshield respond  -i output/alerts.json            (dry run)
  python -m webshield run      -i data/sample_access.log        (full pipeline)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .detections import detect
from .parser import parse_file
from .simulate import generate
from .soar import playbook

COLORS = {"critical": "\033[95m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[94m"}
DEC_COLORS = {"BLOCK": "\033[91m", "ESCALATE": "\033[93m", "MONITOR": "\033[92m"}
RESET = "\033[0m"


def _c(text, color, enabled):
    return f"{color}{text}{RESET}" if enabled else text


def cmd_simulate(a):
    Path(a.output).parent.mkdir(parents=True, exist_ok=True)
    Path(a.output).write_text(generate(seed=a.seed))
    print(f"[+] wrote simulated access log -> {a.output}")


def cmd_detect(a, quiet=False):
    events = parse_file(a.input)
    alerts = [x.to_dict() for x in detect(events)]
    if a.output:
        Path(a.output).parent.mkdir(parents=True, exist_ok=True)
        Path(a.output).write_text(json.dumps(alerts, indent=2))
    if not quiet:
        color = sys.stdout.isatty()
        print(f"[+] parsed {len(events)} events, {len(alerts)} alerts\n")
        print(f"{'SEVERITY':10} {'RULE':7} {'SOURCE IP':15} {'COUNT':>5}  NAME")
        for x in alerts:
            sev = _c(f"{x['severity']:10}", COLORS[x["severity"]], color)
            print(f"{sev} {x['rule_id']:7} "
                  f"{x['src_ip']:15} {x['count']:>5}  {x['name']}")
    return alerts


def cmd_respond(a, alerts=None):
    if alerts is None:
        alerts = json.loads(Path(a.input).read_text())
    cases = playbook.run(alerts, dry_run=not a.live, out_dir=a.cases)
    color = sys.stdout.isatty()
    mode = "LIVE" if a.live else "DRY RUN"
    print(f"\n[+] SOAR playbook ({mode}) - {len(cases)} sources triaged\n")
    print(f"{'DECISION':9} {'RISK':>4}  {'SOURCE IP':15} {'INTEL':>5}  ACTIONS")
    for c in cases:
        acts = ", ".join(f"{x['action']}" for x in c["actions"]) or "-"
        dec = _c(f"{c['decision']:9}", DEC_COLORS[c["decision"]], color)
        print(f"{dec} {c['risk_score']:>4}  "
              f"{c['src_ip']:15} {c['enrichment']['reputation']:>5}  {acts}")
    print(f"\n[+] case files -> {a.cases}/")
    return cases


def main(argv=None):
    p = argparse.ArgumentParser(prog="webshield", description="Web attack detection & response toolkit")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("simulate", help="generate a sample access log with attack scenarios")
    s.add_argument("-o", "--output", default="data/sample_access.log")
    s.add_argument("--seed", type=int, default=7)

    d = sub.add_parser("detect", help="run detections over an access log")
    d.add_argument("-i", "--input", required=True)
    d.add_argument("-o", "--output", default="output/alerts.json")

    r = sub.add_parser("respond", help="run the SOAR playbook on alerts JSON")
    r.add_argument("-i", "--input", default="output/alerts.json")
    r.add_argument("--cases", default="output/cases")
    r.add_argument("--live", action="store_true", help="execute real WAF/Slack actions (default: dry run)")

    f = sub.add_parser("run", help="detect + respond in one step")
    f.add_argument("-i", "--input", default="data/sample_access.log")
    f.add_argument("-o", "--output", default="output/alerts.json")
    f.add_argument("--cases", default="output/cases")
    f.add_argument("--live", action="store_true")

    a = p.parse_args(argv)
    if a.cmd == "simulate":
        cmd_simulate(a)
    elif a.cmd == "detect":
        cmd_detect(a)
    elif a.cmd == "respond":
        cmd_respond(a)
    elif a.cmd == "run":
        alerts = cmd_detect(a)
        cmd_respond(a, alerts)


if __name__ == "__main__":
    main()
