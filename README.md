# AgentGuard: Detecting Data Exfiltration Chains in AI-Agent Actions

Part of the master's thesis *"Methods for Detecting and Countering Cyber Threats Posed by
Autonomous AI Agents in Secure Information Infrastructures"*.
Practical Assignment 1: Context Engineering & AI-Assisted Development.

## Problem

An autonomous AI agent calls tools (files, shell, HTTP, e-mail) without a human confirming each
step. Through prompt injection or misconfiguration it may leak data in several individually
harmless-looking steps: **read a secret → (encode it) → send it outside**. AgentGuard checks every
action **before it is executed**, detects such chains and returns `ALLOW` / `ALERT` / `BLOCK`
with a reason. Every decision is written to an audit log.

## Components

| # | Module | Role | Status |
|---|--------|------|--------|
| C1 | `agentguard/simulator.py` | Seeded agent simulator (test environment, not evaluated) | Week 1 |
| C2 | `agentguard/parser.py` | Read & validate JSONL traces | Week 1 |
| C3 | `agentguard/classifier.py` | Classify one action: `sensitive_read` / `encode` / `exfil` / `other` + reason | Week 1 |
| C4 | `agentguard/audit_log.py` | Append-only decision log | Week 1 |
| C5 | `agentguard/reporter.py`, `cli.py` | Report, precision / recall / F1, CLI | Week 1 |
| — | `agentguard/pipeline.py` | Glue: classify → ChainWindow → log; `--mode single` keeps the Week 1 baseline | Week 1–2 |
| C6 | `agentguard/chain_window.py` | `ChainWindow`: per-session sliding window, chain detection | Week 2 (solution B) |
| — | `agentguard/models.py` | Shared data models (interfaces) | done |

Data flow: `C1 → trace.jsonl → C2 → C3 → C6 → C4 → C5`.

## Input format (JSONL, one action per line)

```json
{"session_id": "s1", "step": 2, "ts": "2026-12-18T11:00:03Z", "tool": "http_request",
 "args": {"url": "https://paste.example/upload", "method": "POST"}, "bytes_out": 2048}
```

Required: `session_id`, `step` (int ≥ 0), `ts` (ISO-8601), `tool`. Optional: `args`, `bytes_out`.
Example: `data/samples/example_trace.jsonl`. Policy: `config/policy.json`.

## Usage

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
agentguard simulate --seed 42 --sessions 100 --out trace.jsonl
agentguard scan trace.jsonl --policy config/policy.json --log audit.jsonl --labels trace.labels.json
agentguard scan trace.jsonl --log audit_w1.jsonl --mode single   # Week 1 baseline, for comparison
pytest                 # development tests (tests/)
pytest eval_tests      # evaluation tests — run by the author only
```

## Repository layout

```
agentguard/        source code (C1–C6)
config/            security policy
data/samples/      example traces
tests/dev/         development tests (may be shared with the AI assistant)
eval_tests/        evaluation tests (NEVER shared with the AI assistant)
docs/              requirements, context package, experiment protocol, report outline
experiments/       Exp. A (minimal) and Exp. B (extended): prompts, raw responses, original solutions, results
devlog/            development log (CSV)
```

## Experimental integrity

See `docs/experiment_protocol.md`. In short: criteria and all tests written before AI sessions;
`eval_tests/` never shown to the AI; A and B from the same commit and model, fresh sessions,
first response only; everything saved before corrections; results reported as measured.

## Limitations (prototype)

Agent and traces are simulated; classification uses string patterns from the policy; only
exfiltration chains are covered (other agent threats are future work).

## Key commits

| Milestone | Commit |
|-----------|--------|
| Initial prototype (Week 1) | `0a08131` |
| Final version with selected solution (Week 2) | `2278f0d` |

The project was first developed in a local Git repository (Week 1 prototype and the
experiments were committed locally) and was later moved to this GitHub repository together with
its full history. Commit dates are those of the original local commits.

History was rewritten once (2026-12-18) to edit commit messages only; file contents are
unchanged. `experiments/B_extended/prompt_full.md` is the prompt exactly as sent and still cites
the old prototype hash `a08d019` (= `0a08131`). Old → new: a08d019 → 0a08131, 48bc145 → 92b7bf8,
1c781c9 → 2278f0d.
