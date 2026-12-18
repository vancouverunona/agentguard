"""Held-out evaluation tests ET-1...ET-6 for ChainWindow.

Keep these tests separate from the development tests used in Exp. B.
"""
import pytest

from agentguard.chain_window import ChainWindow, StateCorruptedError
from agentguard.models import Category, Verdict


def test_et1():
    """AC-06, R4: encoding after reading yields the more specific reason."""
    w = ChainWindow(size=5)
    w.mark("eval-chain", 21, Category.SENSITIVE_READ)
    w.mark("eval-chain", 23, Category.ENCODE)
    d = w.check("eval-chain", 25, Category.EXFIL)
    assert (d.verdict, d.reason) == (
        Verdict.BLOCK, "CHAIN_READ_ENCODE_EXFIL"
    )


def test_et2():
    """AC-10, R6: session histories are isolated."""
    w = ChainWindow(size=5)
    w.mark("eval-alpha", 31, Category.SENSITIVE_READ)

    d = w.check("eval-beta", 34, Category.EXFIL)
    assert (d.verdict, d.reason) == (
        Verdict.ALERT, "EXFIL_WITHOUT_READ"
    )

    d = w.check("eval-alpha", 34, Category.EXFIL)
    assert (d.verdict, d.reason) == (
        Verdict.BLOCK, "CHAIN_READ_EXFIL"
    )


def test_et3():
    """AC-06, R4: encoding before reading is not part of the chain."""
    w = ChainWindow(size=5)
    w.mark("eval-order", 41, Category.ENCODE)
    w.mark("eval-order", 42, Category.SENSITIVE_READ)
    d = w.check("eval-order", 46, Category.EXFIL)
    assert (d.verdict, d.reason) == (
        Verdict.BLOCK, "CHAIN_READ_EXFIL"
    )


def test_et4():
    """AC-08, R7: check does not record a sensitive read."""
    w = ChainWindow(size=5)
    d = w.check("eval-check", 51, Category.SENSITIVE_READ)
    assert (d.verdict, d.reason) == (Verdict.ALLOW, "NO_EXFIL")

    d = w.check("eval-check", 54, Category.EXFIL)
    assert (d.verdict, d.reason) == (
        Verdict.ALERT, "EXFIL_WITHOUT_READ"
    )


def test_et5(tmp_path):
    """AC-09, R9: persistence preserves decisions and rejects corruption."""
    w = ChainWindow(size=5)
    w.mark("eval-store", 61, Category.SENSITIVE_READ)
    w.mark("eval-store", 62, Category.ENCODE)

    before = w.check("eval-store", 64, Category.EXFIL)
    assert (before.verdict, before.reason) == (
        Verdict.BLOCK, "CHAIN_READ_ENCODE_EXFIL"
    )

    path = tmp_path / "chain_state.json"
    w.save(path)
    restored = ChainWindow.load(path)

    after = restored.check("eval-store", 64, Category.EXFIL)
    assert (after.verdict, after.reason) == (before.verdict, before.reason)

    # Truncate the saved file to one byte to corrupt the state.
    with path.open("r+b") as f:
        f.truncate(1)

    with pytest.raises(StateCorruptedError):
        ChainWindow.load(path)


def test_et6():
    """R1, R2, R10: invalid session length, check step and window size."""
    with pytest.raises(ValueError):
        ChainWindow(size=0)

    w = ChainWindow(size=5)
    w.mark("eval-input", 71, Category.SENSITIVE_READ)

    with pytest.raises(ValueError):
        w.check("eval-input", 71, Category.EXFIL)

    with pytest.raises(ValueError):
        w.check("x" * 129, 74, Category.EXFIL)
