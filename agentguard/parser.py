"""C2: read and validate JSONL agent traces.

Required fields per line: session_id (non-empty str), step (int >= 0), ts (ISO-8601 str),
tool (non-empty str). Optional: args (object), bytes_out (int >= 0). Unknown fields are ignored.
Invalid lines never stop parsing: they go to ParseResult.errors with their 1-based line number.
Blank lines are skipped.
"""
from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import Event, ParseError, ParseResult


class _LineError(Exception):
    pass


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_ts(value: Any) -> datetime:
    if not isinstance(value, str) or not value:
        raise _LineError("field 'ts' must be a non-empty ISO-8601 string")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise _LineError(f"field 'ts' is not a valid ISO-8601 time: {value!r}") from None


def event_from_dict(obj: Any) -> Event:
    """Validate one decoded JSON object and build an Event. Raises _LineError."""
    if not isinstance(obj, dict):
        raise _LineError("line is not a JSON object")
    for name in ("session_id", "step", "ts", "tool"):
        if name not in obj:
            raise _LineError(f"missing required field '{name}'")

    session_id = obj["session_id"]
    if not isinstance(session_id, str) or not session_id:
        raise _LineError("field 'session_id' must be a non-empty string")
    step = obj["step"]
    if not _is_int(step) or step < 0:
        raise _LineError("field 'step' must be an integer >= 0")
    ts = _parse_ts(obj["ts"])
    tool = obj["tool"]
    if not isinstance(tool, str) or not tool:
        raise _LineError("field 'tool' must be a non-empty string")
    args = obj.get("args", {})
    if not isinstance(args, dict):
        raise _LineError("field 'args' must be a JSON object")
    bytes_out = obj.get("bytes_out", 0)
    if not _is_int(bytes_out) or bytes_out < 0:
        raise _LineError("field 'bytes_out' must be an integer >= 0")

    return Event(session_id=session_id, step=step, ts=ts, tool=tool, args=args, bytes_out=bytes_out)


def event_to_dict(event: Event) -> dict[str, Any]:
    """Inverse of event_from_dict; ts is written in UTC with a trailing 'Z'."""
    ts = event.ts.isoformat().replace("+00:00", "Z")
    obj: dict[str, Any] = {"session_id": event.session_id, "step": event.step, "ts": ts,
                           "tool": event.tool, "args": event.args}
    if event.bytes_out:
        obj["bytes_out"] = event.bytes_out
    return obj


def write_trace(events: Iterable[Event], path: str | Path) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for event in events:
            fh.write(json.dumps(event_to_dict(event), ensure_ascii=False) + "\n")


def parse_lines(lines: Iterable[str]) -> ParseResult:
    events: list[Event] = []
    errors: list[ParseError] = []
    for line_no, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(ParseError(line_no, f"invalid JSON: {exc.msg}"))
            continue
        try:
            events.append(event_from_dict(obj))
        except _LineError as exc:
            errors.append(ParseError(line_no, str(exc)))
    return ParseResult(events=events, errors=errors)


def parse_trace(path: str | Path) -> ParseResult:
    with open(path, encoding="utf-8") as fh:
        return parse_lines(fh)
