```python
"""C6: ChainWindow -- per-session sliding window that detects exfiltration chains.

Chain: read a secret -> (optionally encode it) -> send it outside.

For every session only three numbers are kept: the step of the most recent SENSITIVE_READ,
the step of the most recent ENCODE and the last marked step. Memory per session is therefore
constant and does not depend on the session length.

Usage by the caller, for each action:
    decision = window.check(session_id, step, category)   # never changes state
    if decision.verdict is not Verdict.BLOCK:
        ... execute the action ...
        window.mark(session_id, step, category)

State file format (written by save, read by load):
    line 1:  SHA-256 hex digest of the payload bytes
    rest:    payload -- canonical JSON, UTF-8
The digest covers the raw payload bytes, so any modification or truncation is detected.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading

from .models import Category, Decision, Verdict

__all__ = [
    "ChainWindow",
    "StateCorruptedError",
    "NO_EXFIL",
    "EXFIL_WITHOUT_READ",
    "CHAIN_READ_EXFIL",
    "CHAIN_READ_ENCODE_EXFIL",
]

NO_EXFIL = "NO_EXFIL"
EXFIL_WITHOUT_READ = "EXFIL_WITHOUT_READ"
CHAIN_READ_EXFIL = "CHAIN_READ_EXFIL"
CHAIN_READ_ENCODE_EXFIL = "CHAIN_READ_ENCODE_EXFIL"

MAX_SESSION_ID_LENGTH = 128

_FORMAT_VERSION = 1
_DIGEST_HEX_LENGTH = 64  # SHA-256

# Per-session state: (last SENSITIVE_READ step | None, last ENCODE step | None, last marked step).
_State = tuple[int | None, int | None, int]


class StateCorruptedError(Exception):
    """The state file is unreadable, damaged, truncated or fails its checksum."""


def _is_int(value: object) -> bool:
    """True for a real int; bool is rejected although it is a subclass of int."""
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_size(size: object) -> None:
    if not _is_int(size) or size < 1:
        raise ValueError("size must be an int >= 1")


def _validate_input(session_id: object, step: object, category: object) -> None:
    """R1: validate the arguments shared by check and mark."""
    if not isinstance(session_id, str):
        raise ValueError("session_id must be a string")
    if not session_id:
        raise ValueError("session_id must not be empty")
    if len(session_id) > MAX_SESSION_ID_LENGTH:
        raise ValueError(f"session_id must be at most {MAX_SESSION_ID_LENGTH} characters")
    if not _is_int(step) or step < 0:
        raise ValueError("step must be an int >= 0")
    if not isinstance(category, Category):
        raise ValueError("category must be a Category")


class ChainWindow:
    """Remembers recent actions of each agent session and decides on new ones."""

    def __init__(self, size: int = 5) -> None:
        _validate_size(size)  # R10
        self._size = size
        self._sessions: dict[str, _State] = {}
        self._lock = threading.Lock()

    @property
    def size(self) -> int:
        """Window size W, in steps."""
        return self._size

    # --- decisions ---------------------------------------------------------------------

    def check(self, session_id: str, step: int, category: Category) -> Decision:
        """Verdict for an action BEFORE it is executed. Never changes state."""
        _validate_input(session_id, step, category)  # R1
        with self._lock:
            state = self._sessions.get(session_id)  # .get: no entry is created (R7)

        if state is None:
            last_read = last_encode = None
        else:
            last_read, last_encode, last_step = state
            if step <= last_step:  # R2
                raise ValueError(
                    f"step {step} is not greater than the last marked step {last_step} "
                    f"of session {session_id!r}"
                )

        if category is not Category.EXFIL:  # R3
            verdict, reason = Verdict.ALLOW, NO_EXFIL
        elif last_read is not None and step - last_read <= self._size:  # R4
            verdict = Verdict.BLOCK
            if last_encode is not None and last_encode > last_read:
                reason = CHAIN_READ_ENCODE_EXFIL
            else:
                reason = CHAIN_READ_EXFIL
        else:  # R5
            verdict, reason = Verdict.ALERT, EXFIL_WITHOUT_READ

        return Decision(session_id, step, verdict, reason, category)

    def mark(self, session_id: str, step: int, category: Category) -> None:
        """Record an action that was executed (verdict ALLOW or ALERT)."""
        _validate_input(session_id, step, category)
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                last_read = last_encode = None
            else:
                last_read, last_encode, last_step = state
                if step <= last_step:  # R8: raised before anything is modified
                    raise ValueError(
                        f"step {step} is not greater than the last marked step {last_step} "
                        f"of session {session_id!r}"
                    )
            if category is Category.SENSITIVE_READ:
                last_read = step
            elif category is Category.ENCODE:
                last_encode = step
            self._sessions[session_id] = (last_read, last_encode, step)

    # --- persistence -------------------------------------------------------------------

    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); the file carries a SHA-256 checksum."""
        with self._lock:
            sessions = {sid: list(state) for sid, state in self._sessions.items()}
        payload = json.dumps(
            {"version": _FORMAT_VERSION, "sessions": sessions},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        data = hashlib.sha256(payload).hexdigest().encode("ascii") + b"\n" + payload

        target = os.fspath(path)
        directory = os.path.dirname(os.path.abspath(target))
        # The temp file lives in the target directory so that os.replace stays on one
        # file system and is atomic.
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".chain_window-", suffix=".tmp")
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
        self._fsync_directory(directory)

    @staticmethod
    def _fsync_directory(directory: str) -> None:
        """Best effort: make the rename itself durable (not supported on every platform)."""
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)

    @classmethod
    def load(cls, path: str, size: int = 5) -> "ChainWindow":
        """StateCorruptedError if the file is unreadable or the checksum fails."""
        window = cls(size)  # ValueError for an invalid size (R10), before any I/O

        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise StateCorruptedError(f"cannot read state file {path!r}: {exc}") from exc

        digest, sep, payload = data.partition(b"\n")
        if not sep or len(digest) != _DIGEST_HEX_LENGTH:
            raise StateCorruptedError(f"state file {path!r} has no valid checksum header")
        if digest != hashlib.sha256(payload).hexdigest().encode("ascii"):
            raise StateCorruptedError(f"state file {path!r} failed the checksum")

        try:
            obj = json.loads(payload.decode("utf-8"))
        except (ValueError, RecursionError) as exc:  # includes UnicodeDecodeError
            raise StateCorruptedError(f"state file {path!r} is not valid JSON: {exc}") from exc

        window._sessions = cls._sessions_from_obj(obj, path)
        return window

    @staticmethod
    def _sessions_from_obj(obj: object, path: object) -> dict[str, _State]:
        """Rebuild the session table, rejecting anything mark() could not have produced."""

        def bad(message: str) -> StateCorruptedError:
            return StateCorruptedError(f"state file {path!r} is malformed: {message}")

        if not isinstance(obj, dict) or obj.get("version") != _FORMAT_VERSION:
            raise bad("unknown format")
        raw = obj.get("sessions")
        if not isinstance(raw, dict):
            raise bad("'sessions' must be an object")

        sessions: dict[str, _State] = {}
        for sid, entry in raw.items():
            if not sid or len(sid) > MAX_SESSION_ID_LENGTH:
                raise bad("invalid session id")
            if not isinstance(entry, list) or len(entry) != 3:
                raise bad(f"invalid entry for session {sid!r}")
            last_read, last_encode, last_step = entry
            if not _is_int(last_step) or last_step < 0:
                raise bad(f"invalid last step for session {sid!r}")
            for value in (last_read, last_encode):
                if value is not None and not (_is_int(value) and 0 <= value <= last_step):
                    raise bad(f"invalid step for session {sid!r}")
            if last_read is not None and last_read == last_encode:
                raise bad(f"read and encode at the same step for session {sid!r}")
            sessions[sid] = (last_read, last_encode, last_step)
        return sessions
```
