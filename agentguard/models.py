"""Shared data models: the interfaces through which components exchange data.

C1 simulator -> JSONL trace -> C2 parser -> Event
Event -> C3 classifier -> Classification
(Event, Classification) -> C6 ChainWindow (experimental) -> Decision
Decision -> C4 audit log -> C5 reporter / CLI
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Category(str, Enum):
    """Role of a single action in a possible exfiltration chain."""

    SENSITIVE_READ = "sensitive_read"
    ENCODE = "encode"
    EXFIL = "exfil"
    OTHER = "other"


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    ALERT = "ALERT"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class Event:
    """One agent action (one line of a JSONL trace)."""

    session_id: str
    step: int
    ts: datetime
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    bytes_out: int = 0


@dataclass(frozen=True)
class ParseError:
    line_no: int
    message: str


@dataclass
class ParseResult:
    events: list[Event]
    errors: list[ParseError]


@dataclass(frozen=True)
class Classification:
    """Output of the classifier (C3): category of one action and why."""

    category: Category
    reason: str  # e.g. SENSITIVE_PATH, ENCODING_COMMAND, NON_ALLOWLISTED_DOMAIN, NONE


@dataclass(frozen=True)
class Decision:
    """Verdict on one action, written to the audit log (C4)."""

    session_id: str
    step: int
    verdict: Verdict
    reason: str
    category: Category
