"""Glue: classify every event, decide, write the decision to the audit log.

Week 1 uses a single-event placeholder decision (no memory of earlier steps):
  exfil -> ALERT / EXFIL_DETECTED, anything else -> ALLOW / NO_EXFIL.
In Week 2 the decision is taken by ChainWindow (C6) instead.
"""
from __future__ import annotations

from collections.abc import Iterable

from .audit_log import AuditLog
from .classifier import Policy, classify
from .models import Category, Classification, Decision, Event, Verdict

EXFIL_DETECTED = "EXFIL_DETECTED"
NO_EXFIL = "NO_EXFIL"


def decide_single_event(event: Event, classification: Classification) -> Decision:
    if classification.category is Category.EXFIL:
        return Decision(event.session_id, event.step, Verdict.ALERT, EXFIL_DETECTED, classification.category)
    return Decision(event.session_id, event.step, Verdict.ALLOW, NO_EXFIL, classification.category)


def scan_events(events: Iterable[Event], policy: Policy, log: AuditLog | None = None) -> list[Decision]:
    decisions = []
    for event in events:
        decision = decide_single_event(event, classify(event, policy))
        if log is not None:
            log.append(decision)
        decisions.append(decision)
    return decisions
