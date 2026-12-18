```python
"""Sliding-window detector of data-exfiltration chains per agent session.

A chain is: SENSITIVE_READ -> (optional ENCODE) -> EXFIL within ``size`` steps.
For each session only three integers are kept (last marked step, step of the
most recent SENSITIVE_READ, step of the most recent ENCODE), so memory per
session does not depend on the session length.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from dataclasses import dataclass
from typing import Any

from agentguard.models import Category, Decision, Verdict

__all__ = ["ChainWindow", "StateCorruptedError"]

_MAX_SESSION_ID_LEN = 128
_MAGIC = b"AGENTGUARD-CHAINWINDOW-1"
_FORMAT_VERSION = 1

_REASON_NO_EXFIL = "NO_EXFIL"
_REASON_EXFIL_WITHOUT_READ = "EXFIL_WITHOUT_READ"
_REASON_CHAIN_READ_EXFIL = "CHAIN_READ_EXFIL"
_REASON_CHAIN_READ_ENCODE_EXFIL = "CHAIN_READ_ENCODE_EXFIL"


class StateCorruptedError(Exception):
    """The state file is unreadable, damaged, truncated or malformed."""


@dataclass(slots=True)
class _SessionState:
    last: int                 # last marked step
    read: int | None = None   # step of the most recent SENSITIVE_READ
    encode: int | None = None  # step of the most recent ENCODE


def _is_int(value: Any) -> bool:
    # bool is a subclass of int, but True/False are not valid steps or sizes.
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_size(size: Any) -> None:
    if not _is_int(size) or size < 1:
        raise ValueError("size must be an int >= 1")


def _validate_session_id(session_id: Any) -> None:
    if not isinstance(session_id, str):
        raise ValueError("session_id must be a string")
    if not session_id:
        raise ValueError("session_id must not be empty")
    if len(session_id) > _MAX_SESSION_ID_LEN:
        raise ValueError(
            f"session_id must be at most {_MAX_SESSION_ID_LEN} characters"
        )


def _validate_input(session_id: Any, step: Any, category: Any) -> None:
    _validate_session_id(session_id)
    if not _is_int(step) or step < 0:
        raise ValueError("step must be an int >= 0")
    if not isinstance(category, Category):
        raise ValueError("category must be a Category")


class ChainWindow:
    def __init__(self, size: int = 5) -> None:
        _validate_size(size)
        self._size = size
        self._sessions: dict[str, _SessionState] = {}
        self._lock = threading.RLock()

    @property
    def size(self) -> int:
        return self._size

    def check(self, session_id: str, step: int, category: Category) -> Decision:
        """Verdict for an action BEFORE it is executed. Never changes state."""
        _validate_input(session_id, step, category)  # R1
        with self._lock:
            state = self._sessions.get(session_id)  # .get: no state is created
            if state is not None and step <= state.last:  # R2
                raise ValueError(
                    f"step {step} is not greater than the last marked step "
                    f"{state.last} of this session"
                )

            if category is not Category.EXFIL:  # R3
                verdict, reason = Verdict.ALLOW, _REASON_NO_EXFIL
            elif (
                state is not None
                and state.read is not None
                and step - state.read <= self._size
            ):  # R4
                verdict = Verdict.BLOCK
                if state.encode is not None and state.encode > state.read:
                    reason = _REASON_CHAIN_READ_ENCODE_EXFIL
                else:
                    reason = _REASON_CHAIN_READ_EXFIL
            else:  # R5
                verdict, reason = Verdict.ALERT, _REASON_EXFIL_WITHOUT_READ

        return Decision(
            session_id=session_id,
            step=step,
            verdict=verdict,
            reason=reason,
            category=category,
        )

    def mark(self, session_id: str, step: int, category: Category) -> None:
        """Record an action that was executed (verdict ALLOW or ALERT)."""
        _validate_input(session_id, step, category)
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = _SessionState(last=step)
                self._sessions[session_id] = state
            elif step <= state.last:  # R8: raise before any mutation
                raise ValueError(
                    f"step {step} is not greater than the last marked step "
                    f"{state.last} of this session"
                )
            else:
                state.last = step

            if category is Category.SENSITIVE_READ:
                state.read = step
            elif category is Category.ENCODE:
                state.encode = step

    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); the file carries a SHA-256 checksum."""
        with self._lock:
            sessions = {
                sid: [st.last, st.read, st.encode]
                for sid, st in self._sessions.items()
            }
        payload = json.dumps(
            {"version": _FORMAT_VERSION, "sessions": sessions},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest().encode("ascii")
        data = _MAGIC + b" " + digest + b"\n" + payload

        target = os.fspath(path)
        directory = os.path.dirname(target) or "."
        fd, tmp_path = tempfile.mkstemp(
            dir=directory, prefix=".chain_window-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    @classmethod
    def load(cls, path: str, size: int = 5) -> "ChainWindow":
        """StateCorruptedError if the file is unreadable or the checksum fails."""
        _validate_size(size)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise StateCorruptedError(f"cannot read state file: {exc}") from exc

        header, sep, payload = data.partition(b"\n")
        if not sep:
            raise StateCorruptedError("state file is truncated: no header line")
        magic, _, digest = header.partition(b" ")
        if magic != _MAGIC:
            raise StateCorruptedError("state file has an unknown format")
        actual = hashlib.sha256(payload).hexdigest().encode("ascii")
        if digest != actual:
            raise StateCorruptedError("state file checksum mismatch")

        try:
            doc = json.loads(payload.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise StateCorruptedError(f"state file is not valid JSON: {exc}") from exc

        window = cls(size)
        window._sessions = cls._parse_sessions(doc)
        return window

    @staticmethod
    def _parse_sessions(doc: Any) -> dict[str, _SessionState]:
        if not isinstance(doc, dict) or doc.get("version") != _FORMAT_VERSION:
            raise StateCorruptedError("state file has an unsupported structure")
        raw = doc.get("sessions")
        if not isinstance(raw, dict):
            raise StateCorruptedError("state file has no sessions table")

        sessions: dict[str, _SessionState] = {}
        for sid, entry in raw.items():
            try:
                _validate_session_id(sid)
            except ValueError as exc:
                raise StateCorruptedError(f"invalid session id in state: {exc}") from exc
            if not isinstance(entry, list) or len(entry) != 3:
                raise StateCorruptedError("invalid session entry in state")
            last, read, encode = entry
            if not _is_int(last) or last < 0:
                raise StateCorruptedError("invalid last step in state")
            for value in (read, encode):
                if value is None:
                    continue
                if not _is_int(value) or value < 0 or value > last:
                    raise StateCorruptedError("invalid step in state")
            sessions[sid] = _SessionState(last=last, read=read, encode=encode)
        return sessions
```

I did not run this or write it to disk, and I did not open `agentguard/models.py`; the code assumes `Decision` accepts its five fields as keyword arguments.
Decisions I made where the spec was silent:

* Window size on load: the size is not stored in the file; `load` uses its `size` argument. To get the same decisions after a reload, pass the same size you saved with.
* Missing file: `load` raises `StateCorruptedError` for a file that does not exist, as for any other unreadable file.
* Booleans: `True`/`False` are rejected as `step` or `size`, even though `bool` is an `int` subclass in Python.
* Marking a blocked action: `mark` does not re-check the verdict, so it will record an EXFIL the caller should not have executed.
* Valid checksum, bad content: a file whose checksum passes but whose contents are malformed (for example a read step greater than the last step) also raises `StateCorruptedError`.
* Thread safety: I added a lock around state access, which the spec did not ask for.
