# Experiment protocol (fixed before Week 2)

**Research question.** How does adding project source code and development tests to the same
task specification affect the correctness of the AI-generated `ChainWindow` and the time needed
to make it work?

**Hypothesis.**
- **H1:** the Exp. B solution passes at least as many evaluation tests as the Exp. A solution and has
  fewer distinct defects. The expected difference lies mainly in **integration defects** — how
  `ChainWindow` uses the project's existing types (`Category`, `Verdict`, `Decision`, reason
  strings) — because only B sees `models.py`, the calling code and the development tests.
- **H2:** B needs less correction time; its implementation (preparation) time may be longer
  because more context has to be selected and attached.
- **H0:** no difference in TPR or ND. Because the task text already states the rules R1–R10
  precisely, the specification alone may be enough; this is a valid outcome.

| Variable | |
|----------|---|
| Independent | Context given to the AI (A: task text only; B: task text + code + dev tests) |
| Dependent | TPR on ET-1…ET-6, number of distinct defects (ND), TDT (min) |
| Controlled | Same commit, AI tool & model, task text, evaluation tests, machine |

## Rules

1. **Identical task text** in A and B, word for word. No requirement may appear only in B.
2. **Fresh sessions**: no conversation history, memory off, no automatic project indexing.
   Start each session in its **own empty folder** outside the project, so that no project memory
   or instruction files (e.g. Claude Code project memory) are loaded.
   Give the assistant a **separate copy of the project without `eval_tests/`** (Exp. B) or no files (Exp. A).
3. **Clarifying questions**: **not allowed.** The prompt says so; if the assistant asks a question
   instead of producing code, that response is recorded as the first response (failed attempt).
4. **Attempts**: one; only the **first** response is used. No follow-up prompts asking for fixes.
5. **Save before touching**: prompt, raw response, original code → `experiments/<A|B>/`; commit.
6. **Evaluation**: run `pytest eval_tests` on each original solution; record pass/fail per test.
7. **Defects**: group failures by root cause; one root cause = one defect.
8. **Correction**: fix each solution yourself; record time per phase in `timing.md`.
9. **Timing**: implementation = prompt sent → code in repo; verification = running & analysing
   eval tests; correction = fixing until all eval tests pass.
10. **Reporting**: report counts and %, e.g. 4/6 (66.7%). A single comparison supports conclusions
    only about this task, model and context; no difference is also a valid result.
