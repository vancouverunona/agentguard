"""Glue: classify every event, decide, write the decision to the audit log.

Two decision modes:

- "chain" (default, Week 2): ChainWindow (C6) decides before each action is executed.
  ALLOW / ALERT -> the action is executed and marked in the window;
  BLOCK -> the action is not executed and not marked.
  An action that ChainWindow rejects as invalid (e.g. its step does not grow within the
  session) is blocked with reason INVALID_ACTION, so every action still gets one decision.
- "single" (Week 1 baseline, kept for comparison): no memory of earlier steps;
  exfil -> ALERT / EXFIL_DETECTED, anything else -> ALLOW / NO_EXFIL.
"""
from __future__ import annotations

from collections.abc import Iterable

from .audit_log import AuditLog
from .chain_window import ChainWindow
from .classifier import Policy, classify
from .models import Category, Classification, Decision, Event, Verdict

EXFIL_DETECTED = "EXFIL_DETECTED"
NO_EXFIL = "NO_EXFIL"
INVALID_ACTION = "INVALID_ACTION"
MODES = ("chain", "single")


def decide_single_event(event: Event, classification: Classification) -> Decision:
    if classification.category is Category.EXFIL:
        return Decision(event.session_id, event.step, Verdict.ALERT, EXFIL_DETECTED, classification.category)
    return Decision(event.session_id, event.step, Verdict.ALLOW, NO_EXFIL, classification.category)


def decide_with_window(event: Event, classification: Classification, window: ChainWindow) -> Decision:
    try:
        decision = window.check(event.session_id, event.step, classification.category)
    except ValueError:
        return Decision(event.session_id, event.step, Verdict.BLOCK, INVALID_ACTION, classification.category)
    if decision.verdict is not Verdict.BLOCK:
        window.mark(event.session_id, event.step, classification.category)
    return decision


def scan_events(events: Iterable[Event], policy: Policy, log: AuditLog | None = None,
                mode: str = "chain", window: ChainWindow | None = None) -> list[Decision]:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if mode == "chain" and window is None:
        window = ChainWindow(size=policy.window_size)
    decisions = []
    for event in events:
        classification = classify(event, policy)
        if mode == "chain":
            decision = decide_with_window(event, classification, window)
        else:
            decision = decide_single_event(event, classification)
        if log is not None:
            log.append(decision)
        decisions.append(decision)
    return decisions
