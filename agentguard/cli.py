"""Command-line entry point.

agentguard simulate --seed 42 --sessions 100 --out trace.jsonl   (also writes trace.labels.json)
agentguard scan trace.jsonl --policy config/policy.json --log audit.jsonl [--labels trace.labels.json] [--out report.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit_log import AuditLog
from .classifier import load_policy
from .parser import parse_trace, write_trace
from .pipeline import scan_events
from .reporter import build_report, compute_metrics, flagged_sessions
from .simulator import generate_simulation


def _labels_path(trace: str) -> Path:
    p = Path(trace)
    return p.with_name(p.stem + ".labels.json")


def cmd_simulate(args: argparse.Namespace) -> int:
    sim = generate_simulation(args.seed, args.sessions, args.attack_ratio)
    write_trace(sim.events, args.out)
    labels = _labels_path(args.out)
    labels.write_text(json.dumps(sim.labels, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {len(sim.events)} events of {args.sessions} sessions to {args.out}; labels: {labels}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    log_path = Path(args.log)
    if log_path.exists() and log_path.stat().st_size and not args.overwrite:
        print(f"error: audit log {log_path} already exists (use --overwrite)", file=sys.stderr)
        return 2
    if args.overwrite:
        log_path.unlink(missing_ok=True)
    policy = load_policy(args.policy)
    parsed = parse_trace(args.trace)
    decisions = scan_events(parsed.events, policy, AuditLog(log_path))
    report = build_report(decisions, parsed.errors)
    if args.labels:
        labels = json.loads(Path(args.labels).read_text(encoding="utf-8"))
        report["metrics"] = compute_metrics(flagged_sessions(decisions), labels)
    text = json.dumps(report, indent=2)
    if args.out == "-":
        print(text)
    else:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentguard")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sim = sub.add_parser("simulate", help="generate a seeded agent trace and its labels")
    sim.add_argument("--seed", type=int, default=42)
    sim.add_argument("--sessions", type=int, default=100)
    sim.add_argument("--attack-ratio", type=float, default=0.3)
    sim.add_argument("--out", required=True)
    sim.set_defaults(func=cmd_simulate)

    scan = sub.add_parser("scan", help="analyse a JSONL agent trace")
    scan.add_argument("trace")
    scan.add_argument("--policy", default="config/policy.json")
    scan.add_argument("--log", default="audit.jsonl")
    scan.add_argument("--overwrite", action="store_true", help="replace an existing audit log")
    scan.add_argument("--labels", help="session labels JSON, to compute precision / recall / F1")
    scan.add_argument("--out", default="-", help="report path, '-' for stdout")
    scan.set_defaults(func=cmd_scan)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
