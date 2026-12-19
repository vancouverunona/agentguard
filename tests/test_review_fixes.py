"""Tests for the fixes of code-review findings F4–F6 (docs/code_review.md)."""
import json

from agentguard.audit_log import AuditLog
from agentguard.cli import main
from agentguard.models import Category, Decision, Verdict

SAMPLE = "data/samples/example_trace.jsonl"


def test_f4_failed_overwrite_keeps_old_log(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text('{"old": "entry"}\n', encoding="utf-8")
    code = main(["scan", SAMPLE, "--log", str(log), "--overwrite", "--policy", str(tmp_path / "missing.json")])
    assert code == 2
    assert log.read_text(encoding="utf-8") == '{"old": "entry"}\n'


def test_f4_successful_overwrite_replaces_log(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text('{"old": "entry"}\n', encoding="utf-8")
    assert main(["scan", SAMPLE, "--log", str(log), "--overwrite", "--out", str(tmp_path / "r.json")]) == 0
    assert "old" not in log.read_text(encoding="utf-8")
    assert len(AuditLog(log).read_all()) == 6


def test_f5_invalid_labels_json_is_a_clean_error(tmp_path, capsys):
    labels = tmp_path / "labels.json"
    labels.write_text("{not json", encoding="utf-8")
    code = main(["scan", SAMPLE, "--log", str(tmp_path / "a.jsonl"), "--labels", str(labels)])
    assert code == 2
    assert "error:" in capsys.readouterr().err
    assert not (tmp_path / "a.jsonl").exists()   # nothing scanned


def test_f5_labels_must_map_sessions_to_booleans(tmp_path, capsys):
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"demo-exfil": "yes"}), encoding="utf-8")
    assert main(["scan", SAMPLE, "--log", str(tmp_path / "a.jsonl"), "--labels", str(labels)]) == 2
    assert "true/false" in capsys.readouterr().err


def test_f6_context_manager_keeps_file_open_and_appends(tmp_path):
    path = tmp_path / "audit.jsonl"
    d = Decision("s1", 0, Verdict.ALLOW, "NO_EXFIL", Category.OTHER)
    with AuditLog(path) as log:
        log.append(d)
        assert log._fh is not None and not log._fh.closed
        assert len(AuditLog(path).read_all()) == 1      # flushed immediately
        log.append(d)
    assert log._fh is None
    log.append(d)                                        # still works outside the with-block
    assert len(AuditLog(path).read_all()) == 3
