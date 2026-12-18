"""C1 simulator — covers AC-05."""
import hashlib

import pytest

from agentguard.classifier import load_policy
from agentguard.models import Category
from agentguard.parser import write_trace
from agentguard.classifier import classify
from agentguard.simulator import generate_simulation
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_ac05_same_seed_gives_identical_files(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    write_trace(generate_simulation(42, 50, 0.3).events, a)
    write_trace(generate_simulation(42, 50, 0.3).events, b)
    assert sha(a) == sha(b)


def test_different_seed_gives_different_trace(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    write_trace(generate_simulation(1, 50, 0.3).events, a)
    write_trace(generate_simulation(2, 50, 0.3).events, b)
    assert sha(a) != sha(b)


def test_labels_and_attack_sessions_contain_a_chain():
    sim = generate_simulation(42, 100, 0.3)
    assert sum(sim.labels.values()) == 30
    policy = load_policy(ROOT / "config" / "policy.json")
    by_session = {}
    for e in sim.events:
        by_session.setdefault(e.session_id, []).append((e.step, classify(e, policy).category))
    for sid, is_attack in sim.labels.items():
        steps = by_session[sid]
        assert [s for s, _ in steps] == list(range(len(steps)))  # steps 0..n-1
        if is_attack:
            reads = [s for s, c in steps if c is Category.SENSITIVE_READ]
            exfils = [s for s, c in steps if c is Category.EXFIL]
            assert any(0 < x - r <= 5 for r in reads for x in exfils)


def test_invalid_parameters():
    with pytest.raises(ValueError):
        generate_simulation(1, -1, 0.3)
    with pytest.raises(ValueError):
        generate_simulation(1, 10, 1.5)
