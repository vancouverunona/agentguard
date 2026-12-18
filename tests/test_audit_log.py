"""C4 audit log + pipeline — covers AC-04."""
from pathlib import Path

from agentguard.audit_log import AuditLog
from agentguard.classifier import load_policy
from agentguard.models import Decision, Verdict, Category
from agentguard.pipeline import scan_events
from agentguard.simulator import generate

ROOT = Path(__file__).resolve().parent.parent


def test_append_and_read_back(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    d = Decision("s1", 3, Verdict.ALERT, "EXFIL_DETECTED", Category.EXFIL)
    log.append(d)
    log.append(d)
    assert log.read_all() == [d, d]


def test_ac04_one_entry_per_action_with_all_fields(tmp_path):
    events = generate(seed=7, n_sessions=30, attack_ratio=0.3)
    log = AuditLog(tmp_path / "audit.jsonl")
    decisions = scan_events(events, load_policy(ROOT / "config" / "policy.json"), log)
    entries = log.read_all()
    assert len(entries) == len(events) == len(decisions)
    assert [(e.session_id, e.step) for e in entries] == [(e.session_id, e.step) for e in events]
    assert all(e.verdict and e.reason and e.category for e in entries)
