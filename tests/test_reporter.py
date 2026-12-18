"""C5 reporter and CLI."""
import json
from pathlib import Path

from agentguard.cli import main
from agentguard.models import Category, Decision, ParseError, Verdict
from agentguard.reporter import build_report, compute_metrics, flagged_sessions

ROOT = Path(__file__).resolve().parent.parent


def test_report_counts_add_up():
    ds = [Decision("a", 0, Verdict.ALLOW, "NO_EXFIL", Category.OTHER),
          Decision("a", 1, Verdict.ALERT, "EXFIL_DETECTED", Category.EXFIL),
          Decision("b", 0, Verdict.ALLOW, "NO_EXFIL", Category.OTHER)]
    r = build_report(ds, [ParseError(4, "invalid JSON")])
    assert r["total_actions"] == 3
    assert r["by_verdict"] == {"ALLOW": 2, "ALERT": 1, "BLOCK": 0}
    assert sum(r["by_reason"].values()) == 3
    assert r["by_session"]["a"]["actions"] == 2
    assert r["parse_errors"] == [{"line": 4, "message": "invalid JSON"}]
    assert flagged_sessions(ds) == {"a": True, "b": False}


def test_metrics_hand_computed():
    # tp=2 (a,b), fp=1 (c), fn=1 (d), tn=1 (e)
    pred = {"a": True, "b": True, "c": True, "d": False, "e": False}
    labels = {"a": True, "b": True, "c": False, "d": True, "e": False}
    m = compute_metrics(pred, labels)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (2, 1, 1, 1)
    assert m["precision"] == 2 / 3 and m["recall"] == 2 / 3
    assert abs(m["f1"] - 2 / 3) < 1e-12


def test_metrics_zero_denominators():
    m = compute_metrics({}, {"a": False})
    assert (m["precision"], m["recall"], m["f1"]) == (0.0, 0.0, 0.0)


def test_cli_end_to_end(tmp_path, capsys):
    trace, log, out = tmp_path / "t.jsonl", tmp_path / "audit.jsonl", tmp_path / "r.json"
    assert main(["simulate", "--seed", "42", "--sessions", "20", "--out", str(trace)]) == 0
    labels = tmp_path / "t.labels.json"
    assert labels.exists()
    args = ["scan", str(trace), "--policy", str(ROOT / "config" / "policy.json"),
            "--log", str(log), "--labels", str(labels), "--out", str(out)]
    assert main(args) == 0
    report = json.loads(out.read_text())
    n_lines = len(trace.read_text().splitlines())
    assert report["total_actions"] == n_lines == len(log.read_text().splitlines())
    assert sum(report["by_verdict"].values()) == n_lines
    assert {"precision", "recall", "f1"} <= report["metrics"].keys()
    assert report["mode"] == "chain"
    assert main(args) == 2                       # refuses to append to an existing log
    assert main(args + ["--overwrite"]) == 0
    assert len(log.read_text().splitlines()) == n_lines
