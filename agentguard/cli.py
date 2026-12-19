"""Command-line entry point.

agentguard simulate --seed 42 --sessions 100 --out trace.jsonl   (also writes trace.labels.json)
agentguard scan trace.jsonl --policy config/policy.json --log audit.jsonl [--labels trace.labels.json]
                [--mode chain|single] [--out report.json]

Metrics: in "chain" mode a session counts as detected if any action was BLOCKed
(a chain was found); in "single" mode (Week 1 baseline) if any action got ALERT or BLOCK.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit_log import AuditLog
from .classifier import load_policy
from .parser import parse_trace, write_trace
from .models import Verdict
from .pipeline import MODES, scan_events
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


def _error(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


def _load_labels(path: str) -> dict[str, bool]:
    """Session labels: a JSON object mapping session id -> true/false. ValueError if invalid."""
    try:
        labels = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read labels file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"labels file {path} is not valid JSON: {exc}") from exc
    if not isinstance(labels, dict) or not all(
            isinstance(k, str) and isinstance(v, bool) for k, v in labels.items()):
        raise ValueError(f"labels file {path} must map session ids to true/false")
    return labels


def cmd_scan(args: argparse.Namespace) -> int:
    log_path = Path(args.log)
    if log_path.exists() and log_path.stat().st_size and not args.overwrite:
        return _error(f"audit log {log_path} already exists (use --overwrite)")
    # Load every input first: the old audit log is replaced only when the scan can run.
    try:
        policy = load_policy(args.policy)
        parsed = parse_trace(args.trace)
        labels = _load_labels(args.labels) if args.labels else None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return _error(f"cannot load input: {exc}")
    if args.overwrite:
        log_path.unlink(missing_ok=True)
    with AuditLog(log_path) as log:
        decisions = scan_events(parsed.events, policy, log, mode=args.mode)
    report = build_report(decisions, parsed.errors)
    report["mode"] = args.mode
    if labels is not None:
        verdicts = frozenset({Verdict.BLOCK}) if args.mode == "chain" else frozenset({Verdict.ALERT, Verdict.BLOCK})
        report["metrics"] = compute_metrics(flagged_sessions(decisions, verdicts), labels)
        report["metrics"]["detected_if"] = sorted(v.value for v in verdicts)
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
    scan.add_argument("--mode", choices=MODES, default="chain",
                      help="chain = ChainWindow (default); single = Week 1 baseline without memory")
    scan.add_argument("--out", default="-", help="report path, '-' for stdout")
    scan.set_defaults(func=cmd_scan)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
