"""C4: append-only audit log of decisions (JSONL), one entry per processed action."""
from __future__ import annotations

import json
from pathlib import Path

from .models import Category, Decision, Verdict


def decision_to_dict(decision: Decision) -> dict:
    return {
        "session_id": decision.session_id,
        "step": decision.step,
        "verdict": decision.verdict.value,
        "reason": decision.reason,
        "category": decision.category.value,
    }


def decision_from_dict(obj: dict) -> Decision:
    return Decision(
        session_id=obj["session_id"],
        step=obj["step"],
        verdict=Verdict(obj["verdict"]),
        reason=obj["reason"],
        category=Category(obj["category"]),
    )


class AuditLog:
    """Entries are only ever appended; existing lines are never rewritten.

    Used as a context manager (``with AuditLog(path) as log:``) the file stays open for the
    whole scan; otherwise every ``append`` opens and closes it. Each entry is flushed at once.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self._fh = None

    def __enter__(self) -> "AuditLog":
        self._fh = open(self.path, "a", encoding="utf-8", newline="\n")
        return self

    def __exit__(self, *exc_info) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def append(self, decision: Decision) -> None:
        line = json.dumps(decision_to_dict(decision)) + "\n"
        if self._fh is not None:
            self._fh.write(line)
            self._fh.flush()
            return
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)

    def read_all(self) -> list[Decision]:
        with open(self.path, encoding="utf-8") as fh:
            return [decision_from_dict(json.loads(line)) for line in fh if line.strip()]
