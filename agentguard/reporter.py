"""C5: summary report and detection-quality metrics."""
from __future__ import annotations

from collections import Counter

from .models import Decision, ParseError, Verdict


def build_report(decisions: list[Decision], errors: list[ParseError]) -> dict:
    """Counts per verdict, reason and session; JSON-serialisable."""
    by_verdict = {v.value: 0 for v in Verdict}
    by_verdict.update(Counter(d.verdict.value for d in decisions))
    sessions: dict[str, dict] = {}
    for d in decisions:
        s = sessions.setdefault(d.session_id, {"actions": 0, "verdicts": {v.value: 0 for v in Verdict}})
        s["actions"] += 1
        s["verdicts"][d.verdict.value] += 1
    return {
        "total_actions": len(decisions),
        "parse_errors": [{"line": e.line_no, "message": e.message} for e in errors],
        "by_verdict": by_verdict,
        "by_reason": dict(sorted(Counter(d.reason for d in decisions).items())),
        "by_session": dict(sorted(sessions.items())),
    }


def flagged_sessions(decisions: list[Decision],
                     verdicts: frozenset[Verdict] = frozenset({Verdict.ALERT, Verdict.BLOCK})) -> dict[str, bool]:
    """A session is flagged if any of its actions got one of `verdicts` (default: ALERT or BLOCK)."""
    flagged: dict[str, bool] = {}
    for d in decisions:
        flagged[d.session_id] = flagged.get(d.session_id, False) or d.verdict in verdicts
    return flagged


def _ratio(num: int, den: int) -> float:
    return num / den if den else 0.0


def compute_metrics(predicted: dict[str, bool], labels: dict[str, bool]) -> dict[str, float]:
    """Precision, recall, F1 over the sessions in `labels` (True = contains exfiltration).

    A session missing from `predicted` counts as not flagged. Zero denominators give 0.0.
    """
    tp = fp = fn = tn = 0
    for session, actual in labels.items():
        pred = predicted.get(session, False)
        if pred and actual:
            tp += 1
        elif pred:
            fp += 1
        elif actual:
            fn += 1
        else:
            tn += 1
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}
