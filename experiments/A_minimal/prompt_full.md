# Task: implement ChainWindow

You are working on **AgentGuard**, a Python tool that checks every action of an autonomous AI
agent before it is executed and detects data-exfiltration chains:
**read a secret → (optionally encode it) → send it outside**. Each action has already been
classified into one of four categories. Your task is to implement the component that remembers
recent actions of each agent session and decides whether a new action is allowed.

Implement the module **`agentguard/chain_window.py`**.

## Types you must use

They already exist in the module `agentguard.models`; import them from there, do not redefine them.

- `Category` — enum: `SENSITIVE_READ`, `ENCODE`, `EXFIL`, `OTHER`.
- `Verdict` — enum: `ALLOW`, `ALERT`, `BLOCK`.
- `Decision` — result of a check, with the fields `session_id`, `step`, `verdict`, `reason`,
  `category` (in this order).

## Interface

```python
class StateCorruptedError(Exception): ...

class ChainWindow:
    def __init__(self, size: int = 5) -> None: ...
    def check(self, session_id: str, step: int, category: Category) -> Decision:
        """Verdict for an action BEFORE it is executed. Never changes state."""
    def mark(self, session_id: str, step: int, category: Category) -> None:
        """Record an action that was executed (verdict ALLOW or ALERT)."""
    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); the file carries a SHA-256 checksum."""
    @classmethod
    def load(cls, path: str, size: int = 5) -> "ChainWindow":
        """StateCorruptedError if the file is unreadable or the checksum fails."""
```

`size` is the window size **W** (number of steps). For each session the window keeps only the
step of the most recent `SENSITIVE_READ`, the step of the most recent `ENCODE` and the last
marked step, so memory per session does not depend on session length.

## Verdicts and reasons

| Verdict | Reason (exact string) | When |
|---------|-----------------------|------|
| ALLOW | `NO_EXFIL` | the action is not `EXFIL` |
| ALERT | `EXFIL_WITHOUT_READ` | `EXFIL`, no `SENSITIVE_READ` of this session within the last W steps |
| BLOCK | `CHAIN_READ_EXFIL` | `EXFIL`, a `SENSITIVE_READ` of this session within the last W steps |
| BLOCK | `CHAIN_READ_ENCODE_EXFIL` | as above, and an `ENCODE` was marked after that read |

The returned `Decision` carries the `session_id`, `step` and `category` that were passed to `check`.

## Rules of `check`, in order

- **R1.** Invalid input → `ValueError`: `session_id` must be a non-empty string of at most 128
  characters; `step` must be an int ≥ 0; `category` must be a `Category`.
- **R2.** `step` ≤ last marked step of this session → `ValueError` (steps must grow).
- **R3.** `category` is not `EXFIL` → `ALLOW / NO_EXFIL`.
- **R4.** `EXFIL` and the session's last `SENSITIVE_READ` step `r` satisfies `step − r ≤ W` →
  `BLOCK`; reason `CHAIN_READ_ENCODE_EXFIL` if an `ENCODE` was marked at a step > `r`,
  otherwise `CHAIN_READ_EXFIL`.
- **R5.** `EXFIL` and no such read (none, or `step − r > W`) → `ALERT / EXFIL_WITHOUT_READ`.

## Other rules

- **R6.** Sessions are independent: actions of one session never affect decisions of another.
- **R7.** `check` never changes state.
- **R8.** `mark` with `step` ≤ last marked step of the session → `ValueError`, state unchanged.
- **R9.** `save` → `load` gives a window that makes the same decisions; a damaged or truncated
  file → `StateCorruptedError`.
- **R10.** `size` must be an int ≥ 1, otherwise `ValueError`.

How it is used: for each action the caller calls `check`; on `ALLOW` or `ALERT` the action is
executed and the caller then calls `mark`; on `BLOCK` the action is not executed and not marked.

## Constraints

- Python 3.11+, standard library only.
- Do not ask clarifying questions; make reasonable decisions where something is not specified.
- Answer with the **complete content of `agentguard/chain_window.py`** in one Python code block.
