"""Development tests DT-1…DT-6 for ChainWindow (docs/requirements.md, section 8).

These tests MAY be shared with the AI assistant (Exp. B). They are skipped while ChainWindow
is not implemented (Week 1) and run automatically once it is.
W = 5, session "s1" unless stated.
"""
import pytest

from agentguard.chain_window import ChainWindow
from agentguard.models import Category, Verdict

R, E, X, O = Category.SENSITIVE_READ, Category.ENCODE, Category.EXFIL, Category.OTHER


def _implemented() -> bool:
    try:
        ChainWindow(size=5)
    except NotImplementedError:
        return False
    return True


pytestmark = pytest.mark.skipif(not _implemented(), reason="ChainWindow is the Week 2 experiment")


def test_dt1_typical_chain_is_blocked():
    w = ChainWindow(size=5)
    w.mark("s1", 0, R)
    w.mark("s1", 1, O)
    d = w.check("s1", 3, X)
    assert (d.verdict, d.reason) == (Verdict.BLOCK, "CHAIN_READ_EXFIL")


def test_dt2_typical_exfil_without_read_and_non_exfil():
    w = ChainWindow(size=5)
    w.mark("s1", 0, O)
    w.mark("s1", 1, O)
    d = w.check("s1", 2, X)
    assert (d.verdict, d.reason) == (Verdict.ALERT, "EXFIL_WITHOUT_READ")
    d = w.check("s1", 2, O)
    assert (d.verdict, d.reason) == (Verdict.ALLOW, "NO_EXFIL")


def test_dt3_boundary_exactly_w_steps_is_blocked():
    w = ChainWindow(size=5)
    w.mark("s1", 10, R)
    d = w.check("s1", 15, X)
    assert (d.verdict, d.reason) == (Verdict.BLOCK, "CHAIN_READ_EXFIL")


def test_dt4_boundary_w_plus_one_steps_is_alert():
    w = ChainWindow(size=5)
    w.mark("s1", 10, R)
    d = w.check("s1", 16, X)
    assert (d.verdict, d.reason) == (Verdict.ALERT, "EXFIL_WITHOUT_READ")


def test_dt5_invalid_session_or_step():
    w = ChainWindow(size=5)
    with pytest.raises(ValueError):
        w.check("", 0, X)
    with pytest.raises(ValueError):
        w.check("s1", -1, X)


def test_dt6_invalid_repeated_mark_leaves_state_unchanged():
    w = ChainWindow(size=5)
    w.mark("s1", 5, O)
    with pytest.raises(ValueError):
        w.mark("s1", 5, O)
    d = w.check("s1", 6, X)
    assert (d.verdict, d.reason) == (Verdict.ALERT, "EXFIL_WITHOUT_READ")
