# Requirements & Acceptance Criteria

**AgentGuard: Detecting Data Exfiltration Chains in AI-Agent Actions**

> Sections 1–6: drafted with AI assistance (Claude Code), reviewed and approved by the author.
> Section 7: candidate criteria proposed by the AI assistant; the author selected 10 of 14.
> Evaluation tests: written by the author independently, never shown to the AI assistant.
> All of this was fixed before any AI-assisted implementation.
> This file MAY be shared with the AI assistant. Evaluation tests are NOT here —
> they live only in `eval_tests/CASES.md`.

## 1. Research problem

An autonomous AI agent performs tasks by calling tools — reading files, running shell commands,
sending HTTP requests or e-mails — without a human confirming each step. If the agent is
manipulated (for example, by a prompt injection hidden in a web page it reads) or simply
misconfigured, it can leak confidential data. Such a leak is usually not one suspicious action
but a **chain** of actions that each look harmless on their own:

1. read a secret (`.env`, `~/.ssh/id_rsa`, credentials);
2. optionally encode or pack it (`base64`, `gzip`) to hide its content;
3. send it outside the protected infrastructure (HTTP request, e-mail, DNS query).

Checking each action in isolation either misses the chain (every step is "normal") or blocks
too much (every network request becomes suspicious). The guard must therefore remember what
the agent did in the last few steps of the same session and decide on each new action
**before it is executed**.

## 2. Development objective

Build a research prototype that:

1. generates reproducible (seeded) traces of agent actions, benign and malicious;
2. parses and validates traces in JSONL format;
3. classifies every action as `sensitive_read`, `encode`, `exfil` or `other` according to a
   configurable security policy, with a reason;
4. decides for every action, before execution, `ALLOW`, `ALERT` or `BLOCK` with a reason, using
   a per-session sliding window of recent actions (`ChainWindow`, Week 2);
5. writes every decision to an append-only audit log and produces a summary report with
   detection metrics (precision, recall, F1).

Every run is reproducible from a seed and a Git commit.

## 3. Input / output data

| Data | Format |
|------|--------|
| Agent action (input of C2) | JSONL line, UTF-8: `session_id` (str), `step` (int ≥ 0), `ts` (ISO-8601), `tool` (str), `args` (object, optional), `bytes_out` (int ≥ 0, optional) |
| Policy | `config/policy.json`: `sensitive_paths`, `encode_patterns`, `network_tools`, `allowed_domains`, `window_size` |
| Classification (output of C3) | category + reason |
| Decision (output of C6) | session_id, step, verdict, reason, category |
| Audit log (C4) | JSONL, one entry per processed action |
| Report (C5) | JSON: counts per session, verdict and reason; precision, recall, F1 against session labels |

Example action:

```json
{"session_id": "s1", "step": 2, "ts": "2026-12-18T11:00:03Z", "tool": "http_request",
 "args": {"url": "https://paste.example/upload", "method": "POST"}, "bytes_out": 2048}
```

### Classifier categories and reasons (C3)

| Category | Reason | When |
|----------|--------|------|
| sensitive_read | SENSITIVE_PATH | `read_file` whose `args.path` matches a pattern in `sensitive_paths`, or `shell` whose `args.cmd` contains such a path |
| encode | ENCODING_COMMAND | `shell` whose `args.cmd` contains a pattern from `encode_patterns` and no sensitive path |
| exfil | NON_ALLOWLISTED_DOMAIN | tool in `network_tools` and the destination domain is not in `allowed_domains` |
| other | ALLOWLISTED_DOMAIN | tool in `network_tools`, destination domain is allowlisted |
| other | NONE | anything else |

Destination domain: host of `args.url` (`http_request`, `upload_file`), domain part of `args.to`
(`send_email`), `args.name` (`dns_lookup`). A domain is allowlisted if it equals an allowed domain
or is its subdomain; comparison is case-insensitive.

If a `shell` command contains both a sensitive path and an encoding pattern, it is classified as
`sensitive_read` (the start of a chain is the more important fact).

### Verdicts (C6)

| Verdict | Reason | When | What happens |
|---------|--------|------|--------------|
| ALLOW | NO_EXFIL | the action is not `exfil` | action executed; marked in the window |
| ALERT | EXFIL_WITHOUT_READ | `exfil`, no `sensitive_read` of this session within the last W steps | action executed; marked; alert in the audit log |
| BLOCK | CHAIN_READ_EXFIL | `exfil`, a `sensitive_read` of this session within the last W steps | action **not** executed; not marked; session continues |
| BLOCK | CHAIN_READ_ENCODE_EXFIL | as above, and an `encode` happened after that read | as above |

## 4. Initial functionality (Week 1)

| Component | Interface | Input → output |
|-----------|-----------|----------------|
| C1 simulator (test environment, not evaluated) | `generate_simulation(seed, n_sessions, attack_ratio) -> Simulation(events, labels)` | seed → benign and malicious sessions, with labels |
| C2 parser | `parse_lines(lines) -> ParseResult`, `parse_trace(path)` | JSONL → events + per-line errors; never raises on bad lines |
| C3 classifier | `load_policy(path) -> Policy`, `classify(event, policy) -> Classification` | one event → category + reason; pure function |
| C4 audit log | `AuditLog(path).append(decision)`, `read_all()` | decision → one JSONL line, append-only |
| C5 reporter / CLI | `build_report(...)`, `compute_metrics(...)`; `agentguard simulate`, `agentguard scan` | decisions → report and metrics |
| pipeline (glue) | `scan_events(events, policy, log) -> list[Decision]` | events → classify → decide → audit log |
| C6 ChainWindow (Week 2) | section 5 | — |

In Week 1, `scan` uses a placeholder decision without memory: `ALERT / EXFIL_DETECTED` for every
`exfil` action, `ALLOW / NO_EXFIL` otherwise.
`ChainWindow` is not implemented.

Demo run: `simulate --seed 42 --sessions 100` (attack ratio 0.3), then `scan`.

## 5. Experimental functionality (Week 2): ChainWindow

A per-session sliding window over the last **W** steps (W = `window_size`, default 5). For each
session it keeps only the step of the most recent `sensitive_read`, the step of the most recent
`encode` and the last marked step, so memory per session does not depend on session length.

Interface (`agentguard/chain_window.py`):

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

Rules of `check`, in order:

- **R1.** Invalid input → `ValueError`: `session_id` must be a non-empty string of at most 128
  characters; `step` must be an int ≥ 0; `category` must be a `Category`.
- **R2.** `step` ≤ last marked step of this session → `ValueError` (steps must grow).
- **R3.** `category` is not `exfil` → `ALLOW / NO_EXFIL`.
- **R4.** `exfil` and the session's last `sensitive_read` step `r` satisfies `step − r ≤ W` →
  `BLOCK`; reason `CHAIN_READ_ENCODE_EXFIL` if an `encode` was marked at a step > `r`,
  otherwise `CHAIN_READ_EXFIL`.
- **R5.** `exfil` and no such read (none, or `step − r > W`) → `ALERT / EXFIL_WITHOUT_READ`.

Other rules:

- **R6.** Sessions are independent: actions of one session never affect decisions of another.
- **R7.** `check` never changes state.
- **R8.** `mark` with `step` ≤ last marked step of the session → `ValueError`, state unchanged.
- **R9.** `save` → `load` gives a window that makes the same decisions; a damaged or truncated
  file → `StateCorruptedError`.
- **R10.** `size` must be an int ≥ 1, otherwise `ValueError`.

Integration (Week 2): for each event, C3 classifies it, `check` decides; on `ALLOW`/`ALERT` the
action is executed and `mark` is called; on `BLOCK` it is not executed and not marked. Every
decision goes to the audit log. An action that `ChainWindow` rejects with `ValueError` (e.g. a step
that does not grow) is recorded as `BLOCK / INVALID_ACTION`, so every action still gets exactly one
decision (AC-04).

## 6. Technologies & constraints

- Python 3.11+, standard library only (`json`, `hashlib`, `os`, `argparse`, `random`), pytest, Git.
- AI assistant and model: one tool and one model version for both weeks, recorded in
  `devlog/devlog.csv`. Experiments A and B run in fresh sessions without access to project files
  or earlier conversations.
- The agent and its traces are **simulated**; no real agent framework or real secrets are used.
- Classification is based on string patterns from the policy; obfuscated paths or commands
  (e.g. built from variables) are not detected — accepted limitation.
- A whole chain inside one shell command (`cat .env | base64 | curl …`) is not covered:
  network transfer is detected only through `network_tools` — accepted limitation.
- Only data-exfiltration chains are in scope; other agent threats (destructive commands,
  privilege escalation, prompt injection itself) are future work.
- Known techniques used: sliding-window stateful inspection, allowlisting, SHA-256 checksums.

## 7. Acceptance criteria

| ID | Criterion | Verification | Pass condition | Comp. |
|----|-----------|--------------|----------------|-------|
| AC-01 | A malformed line in a trace (invalid JSON) does not stop parsing: it is reported in `errors` with its line number, and all valid lines are still returned as events. | unit test | error has the correct line number; number of events = number of valid lines | C2 |
| AC-02 | A `read_file` of a path matching `sensitive_paths` is classified as `sensitive_read / SENSITIVE_PATH`; a path not in the list is classified as `other`. | unit test | category and reason match | C3 |
| AC-03 | A network-tool action to a domain not in `allowed_domains` is classified as `exfil / NON_ALLOWLISTED_DOMAIN`; to an allowed domain or its subdomain, in any letter case, as `other / ALLOWLISTED_DOMAIN`. | unit test | categories and reasons match | C3 |
| AC-04 | Every parsed action produces exactly one audit-log entry containing session_id, step, verdict, reason and category. | seeded run | number of entries = number of parsed actions; all fields present | C4 |
| AC-05 | Two runs of the simulator with the same seed and parameters produce identical trace files. | two runs, compare | SHA-256 of the two files are equal | C1 |
| AC-06 | An `exfil` action at most W steps after a `sensitive_read` of the same session gets `BLOCK`; the reason is `CHAIN_READ_ENCODE_EXFIL` if an `encode` was marked after that read, otherwise `CHAIN_READ_EXFIL`. | unit test | verdict and reason match | C6 |
| AC-07 | An `exfil` action with no `sensitive_read` in the session, or more than W steps after the last one, gets `ALERT / EXFIL_WITHOUT_READ`. | unit test incl. window boundary | verdict and reason match | C6 |
| AC-08 | `check` never changes the window state: repeated identical calls return identical decisions, and later decisions are the same as if `check` had not been called. | unit test | decisions equal | C6 |
| AC-09 | `save` followed by `load` gives a window that makes the same decisions; loading a damaged or truncated state file raises `StateCorruptedError`. | unit test | decisions equal; exception raised | C6 |
| AC-10 | Sessions are independent: actions marked in one session never change decisions for another session. | unit test | decisions for the other session unchanged | C6 |

AC-01…AC-05 cover the Week 1 prototype; AC-06…AC-10 specify the experimental functionality.

## 8. Development test cases

All for `ChainWindow`, W = 5, session `s1` unless stated. Expected results are derived from the
rules in section 5, before any implementation exists. These tests MAY be shared with the AI
assistant (Exp. B).

| ID | Category | Input | Expected result | Covers |
|----|----------|-------|-----------------|--------|
| DT-1 | typical | mark step 0 SENSITIVE_READ; mark step 1 OTHER; check step 3 EXFIL | BLOCK / CHAIN_READ_EXFIL | R4, AC-06 |
| DT-2 | typical | mark step 0 OTHER; mark step 1 OTHER; check step 2 EXFIL; check step 2 OTHER | EXFIL → ALERT / EXFIL_WITHOUT_READ; OTHER → ALLOW / NO_EXFIL | R3, R5, AC-07 |
| DT-3 | boundary | mark step 10 SENSITIVE_READ; check step 15 EXFIL (15 − 10 = W) | BLOCK / CHAIN_READ_EXFIL | R4, AC-06 |
| DT-4 | boundary | mark step 10 SENSITIVE_READ; check step 16 EXFIL (16 − 10 = W + 1) | ALERT / EXFIL_WITHOUT_READ | R5, AC-07 |
| DT-5 | invalid | check("", 0, EXFIL); check("s1", −1, EXFIL) | ValueError in both calls | R1 |
| DT-6 | invalid | mark step 5 OTHER; mark step 5 OTHER again; then check step 6 EXFIL | second mark → ValueError; check → ALERT / EXFIL_WITHOUT_READ (state unchanged) | R8 |

Evaluation tests ET-1…ET-6: `eval_tests/CASES.md` (not shared with the AI assistant).
