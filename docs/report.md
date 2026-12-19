# AgentGuard: Detecting Data Exfiltration Chains in AI-Agent Actions

**Practical Assignment 1 — Context Engineering & AI-Assisted Development**  
Course: AI-Assisted Software Development

Master's thesis: *Methods for Detecting and Countering Cyber Threats Posed by Autonomous AI Agents
in Secure Information Infrastructures*

Student: Bagila Zhussupova  
Date: 19.12.2026

Repository: https://github.com/vancouverunona/agentguard  
Prototype commit: `0a08131` · Final commit: `2278f0d`

---

## 1. Project Description

### 1.1 Context and link to the thesis

My master's thesis topic is *"Methods for Detecting and Countering Cyber Threats Posed by
Autonomous AI Agents in Secure Information Infrastructures"*. This assignment covers one part of it: catching an agent that tries to leak data through several
tool calls, and stopping it before the actions run. In the next assignments I plan to add more
protection layers, such as least-privilege rules for tools and taint tracking against indirect
prompt injection.

### 1.2 Research problem

An AI agent works by calling tools. It reads files, runs shell commands and sends HTTP requests
or e-mails, and nobody confirms each step. If someone manipulates the agent (for example with a
prompt injection hidden in a web page) or it is badly configured, it can leak secrets. A leak
like this usually is not one suspicious action. It is a short chain of normal-looking actions:
the agent reads a secret such as `.env` or an SSH key, may encode it with `base64` or `gzip`, and
then sends it to an outside server. If every action is checked on its own, the chain is either
missed or every network request raises an alarm. So the guard has to remember what each session
did recently and decide about each new action before it is executed.

### 1.3 Development objective

The goal was a research prototype that generates reproducible agent traces, parses them,
classifies each action as `sensitive_read`, `encode`, `exfil` or `other` using a policy file,
decides `ALLOW`, `ALERT` or `BLOCK` with a sliding window per session, logs every decision and
reports detection metrics.

## 2. Requirements & Acceptance Criteria

This section is a summary. The full specification is in `docs/requirements.md`.

### 2.1 Input, output and policy

The input is a JSONL trace with one action per line (`session_id`, `step`, `ts`, `tool`, `args`,
`bytes_out`). The policy file `config/policy.json` lists sensitive paths, encoding commands,
network tools, allowed domains and the window size W = 5. For every action the program outputs
one decision (verdict, reason, category). It also writes an append-only audit log and a JSON
report.

| Category | When |
|----------|------|
| sensitive_read | `read_file` of a sensitive path, or a shell command containing one |
| encode | shell command with an encoding pattern and no sensitive path |
| exfil | network tool whose destination domain is not allowlisted |
| other | everything else (including network calls to allowlisted domains) |

| Verdict / reason | When |
|------------------|------|
| ALLOW / NO_EXFIL | the action is not exfil |
| ALERT / EXFIL_WITHOUT_READ | exfil without a sensitive read in the last W steps |
| BLOCK / CHAIN_READ_EXFIL | exfil at most W steps after a sensitive read of the same session |
| BLOCK / CHAIN_READ_ENCODE_EXFIL | as above, with an encode after that read |

### 2.2 Components

| # | Component | Responsibility |
|---|-----------|----------------|
| C1 | simulator | seeded benign and malicious sessions with labels (test environment, not evaluated) |
| C2 | parser | JSONL → events; invalid lines reported with line numbers, never fatal |
| C3 | classifier | one event → category + reason (pure function) |
| C4 | audit log | append-only JSONL, one entry per action |
| C5 | reporter / CLI | counts per verdict/reason/session; precision, recall, F1 |
| C6 | ChainWindow | per-session sliding window; `check` (no state change), `mark`, `save`/`load` |

C1–C5 are the Week 1 prototype. C6 is the part built in the experiment. For each session it
stores only three numbers: the step of the last sensitive read, the step of the last encode and
the last marked step. `check(session_id, step, category)` returns a decision before the action
runs, `mark(...)` records an action that was executed, and `save`/`load` keep the state in a
file. Its behaviour is defined by rules R1–R10. `check` applies R1–R5 in this order:

| Rule | Requirement |
|------|-------------|
| R1 | Invalid input → `ValueError`: `session_id` a non-empty string of at most 128 characters; `step` an int ≥ 0; `category` a `Category` |
| R2 | `step` ≤ last marked step of the session → `ValueError` (steps must grow) |
| R3 | Category is not `exfil` → ALLOW / NO_EXFIL |
| R4 | `exfil` and last sensitive read `r` with `step − r ≤ W` → BLOCK; CHAIN_READ_ENCODE_EXFIL if an encode was marked after `r`, otherwise CHAIN_READ_EXFIL |
| R5 | `exfil` without such a read (none, or `step − r > W`) → ALERT / EXFIL_WITHOUT_READ |
| R6 | Sessions are independent |
| R7 | `check` never changes state |
| R8 | `mark` with `step` ≤ last marked step → `ValueError`, state unchanged |
| R9 | `save` → `load` gives a window with the same decisions (atomic write, SHA-256 checksum); a damaged or truncated file → `StateCorruptedError` |
| R10 | Window size must be an int ≥ 1, otherwise `ValueError` |

After integration, an action with ALLOW or ALERT is executed and marked. An action with BLOCK
is not executed and not marked. If `ChainWindow` rejects an action with `ValueError`, it is
logged as BLOCK / INVALID_ACTION. Other constraints: Python 3.11+, only the standard library,
the same output for the same seed, and every decision goes to the audit log.

### 2.3 Acceptance criteria

| ID | Criterion (short form) | Comp. |
|----|------------------------|-------|
| AC-01 | A malformed trace line is reported with its line number; valid lines are still parsed | C2 |
| AC-02 | Reading a sensitive path → `sensitive_read / SENSITIVE_PATH`; other paths → `other` | C3 |
| AC-03 | Non-allowlisted destination → `exfil`; allowlisted domain or subdomain (any case) → `other` | C3 |
| AC-04 | Exactly one audit-log entry with all fields per parsed action | C4 |
| AC-05 | Same seed and parameters → byte-identical trace (equal SHA-256) | C1 |
| AC-06 | Exfil ≤ W steps after a read → BLOCK with the correct chain reason | C6 |
| AC-07 | Exfil without a read, or > W steps after it → ALERT / EXFIL_WITHOUT_READ | C6 |
| AC-08 | `check` never changes state | C6 |
| AC-09 | `save` → `load` keeps decisions; a damaged file raises `StateCorruptedError` | C6 |
| AC-10 | Sessions are independent | C6 |

### 2.4 Test cases

I wrote twelve test cases before any code existed and took the expected results from the rules.
**Development tests** (allowed to be shown to the AI assistant):

| ID | Category | Input (W = 5, session s1) | Expected |
|----|----------|---------------------------|----------|
| DT-1 | typical | mark 0 READ, mark 1 OTHER; check 3 EXFIL | BLOCK / CHAIN_READ_EXFIL |
| DT-2 | typical | mark 0, 1 OTHER; check 2 EXFIL; check 2 OTHER | ALERT / EXFIL_WITHOUT_READ; ALLOW / NO_EXFIL |
| DT-3 | boundary | mark 10 READ; check 15 EXFIL (= W) | BLOCK / CHAIN_READ_EXFIL |
| DT-4 | boundary | mark 10 READ; check 16 EXFIL (= W + 1) | ALERT / EXFIL_WITHOUT_READ |
| DT-5 | invalid | check("", 0, EXFIL); check("s1", −1, EXFIL) | ValueError |
| DT-6 | invalid | mark 5 OTHER twice; check 6 EXFIL | ValueError; then ALERT (state unchanged) |

**Evaluation tests** ET-1…ET-6 (2 typical, 2 boundary, 2 invalid). I wrote them myself and never
showed them to the AI assistant. They check situations that the development tests do not cover
(W = 5):

| ID | Scenario | Expected |
|----|----------|----------|
| ET-1 | Secret read, encode and external send within the window | BLOCK / CHAIN_READ_ENCODE_EXFIL |
| ET-2 | Secret read in one session; send checked in two different sessions | BLOCK / CHAIN_READ_EXFIL in the original session; ALERT / EXFIL_WITHOUT_READ in the other |
| ET-3 | Encode performed before the secret read | BLOCK / CHAIN_READ_EXFIL |
| ET-4 | Read passed to `check` but not recorded with `mark` | ALLOW / NO_EXFIL for the read; ALERT / EXFIL_WITHOUT_READ for the send |
| ET-5 | Save, load, and load of a damaged state file | identical decision before and after loading; `StateCorruptedError` for the damaged file |
| ET-6 | Invalid window size, repeated step in `check`, session name over the length limit | `ValueError` for each invalid call |

The prototype also has unit and end-to-end tests for AC-01…AC-05.

## 3. Project Context & Prototype

### 3.1 Prepared context

The context I prepared contains the requirements (problem, goal, data formats, categories,
verdicts, rules R1–R10, constraints), the project structure and README, the data models in
`models.py` (`Category`, `Verdict`, `Event`, `Decision`), the interfaces of all components, the
policy, a sample trace and the development tests. `docs/context.md` shows which of these parts
each experiment received.

### 3.2 Implemented initial functionality (Week 1)

The prototype (commit `0a08131`) implements C1–C5 in Python 3.11+ with only the standard
library. In Week 1 there was no memory between steps, so every `exfil` action got
`ALERT / EXFIL_DETECTED`. All 41 prototype tests passed. The DT tests were skipped, because
ChainWindow was not implemented yet on purpose. In a demo run (seed 42, 100 sessions, 30 of them
attacks, 858 actions) the prototype raised 38 alerts. It caught all 30 attacks (recall 1.0), but
also flagged 8 harmless sessions that sent data to an unknown domain without reading any secret
(precision 0.79). I first committed the prototype and the experiments to a local Git repository
and later moved it to GitHub with the full history, so the commit dates are the original local
ones.

### 3.3 Use of AI assistance

I used Claude Code (Claude Opus 5.5) as the assistant. Every significant interaction is recorded
in `devlog/devlog.csv`. The table shows who did what.

| Task | What I did myself | What the AI assistant did |
|------|-------------------|---------------------------|
| Topic and scope | chose the topic and the final title, linked it to my thesis | suggested narrower topics |
| Requirements | checked and approved sections 1–6 | drafted the text |
| Acceptance criteria | selected 10 of 14 candidates before any code was written | proposed 14 candidates |
| Development tests | — | drafted DT-1…DT-6 from the rules |
| Evaluation tests | wrote ET-1…ET-6 (cases and code) | no access at any point |
| Prototype (Week 1) | — | generated C1–C5 and their tests |
| Experiments A and B | prepared empty folders, ran both sessions, saved the answers | generated the two ChainWindow solutions (the object of the experiment) |
| Evaluation | ran the evaluation tests in my own terminal, measured verification time, reported only pass counts | did not see test code or test output |
| Decisions | chose solution B, decided which code-review findings to fix, decided to repeat run A | gave options and recommendations |
| Integration, charts, code review | — | integrated B, built the charts, reviewed the code and fixed three minor issues |
| Report | gave the content and corrections, approved the final text | drafted and revised the text |

Some steps had to be done by me by the rules of the assignment, and I did them myself: defining the
acceptance criteria before using the assistant for code, writing and withholding the evaluation
tests, running the evaluation and recording the results without changing them, choosing the final
solution, and the oral defence. I am responsible for the correctness of the code, the data and the
conclusions.

## 4. Experimental Setup

**Research question.** If the same task text is given together with project code and
development tests, does the AI write a more correct ChainWindow, and does it take less time to get
working code?

**Hypotheses.** I wrote them down before the experiment (`docs/experiment_protocol.md`).
H1: solution B passes at least as many evaluation tests as A and has fewer defects, mostly
problems with the project's types. H2: B needs less correction time but more preparation.
H0: there is no difference in TPR or ND, because the task text already describes the rules
precisely.

| Variable | Definition |
|----------|------------|
| Independent | Context given to the assistant: A = task text only; B = task text + 9 project files (README, models, classifier, audit log, pipeline, CLI, policy, sample trace, development tests) |
| Dependent | TPR on ET-1…ET-6, number of distinct defects (ND), TDT = T_impl + T_verif + T_corr (min) |
| Controlled | Starting commit `0a08131`; tool and model (Claude Code, Claude Opus 5.5) and settings; identical task text (SHA-256 `4a9339af…`); evaluation tests; machine |

**Conditions.** Both prompts were built by `experiments/build_prompts.py`. Prompt B starts with
exactly the same task text as A and then adds the project files from the starting commit. I
removed the lines about the hidden evaluation tests from the README in B, so neither session knew
those tests existed. Each session was new and ran in its own empty folder outside the project,
without history, memory or file access. Clarifying questions were not allowed, and I used only
the first answer. There was one problem: I first sent prompt A in a session that was not opened in
the prepared folder. I did not evaluate that answer and ran A again in the right folder. Prompts,
raw answers and original solutions were committed (`92b7bf8`) before evaluation.

## 5. Results & Discussion

### 5.1 Results

| Metric | Exp. A | Exp. B |
|--------|-------:|-------:|
| Total evaluation tests | 6 | 6 |
| Number of passed tests | 6 | 6 |
| Number of failed tests | 0 | 0 |
| Test Pass Rate, % | 100.0 | 100.0 |
| Number of identified defects | 0 | 0 |
| Implementation time, min | 1 | 1 |
| Verification time, min | 3 | 4 |
| Correction time, min | 0 | 0 |
| Total Development Time, min | 4 | 5 |

![A vs B](../experiments/chart_ab.png)

*Figure 1. Test pass rate, identified defects and development time for Exp. A and Exp. B.*

Both original solutions also passed all 47 project tests (prototype tests and DT-1…DT-6). After
integration I ran the evaluation tests again on the final version, and they passed 6/6.

### 5.2 Discussion

**(1) How did context affect correctness?** I found no difference. Both solutions passed 6/6
and had no defects. So H0 is supported for this task, model and test set, and H1 is not. With
only six tests, one test is 16.7 percentage points, so only large differences could show up.

**(2) What defects appeared in each solution?** The evaluation tests found none. Still, there is
one difference in how the solutions were written. Solution A said that it had not seen
`models.py` and guessed that `Decision` takes keyword arguments. The guess was right because
`Decision` is a dataclass, but with another implementation it would have been an integration bug.
Solution B saw the project code and followed it (relative import, positional `Decision(...)` as in
`pipeline.py`).

**(3) Which required less time?** A: TDT = 1 + 3 + 0 = 4 min. B: 1 + 4 + 0 = 5 min. Generation
took 44 s for A and 52 s for B, and I saved the code right away, so implementation was about one
minute in both cases. Nothing had to be corrected, so the one-minute difference comes from
verification and is within the accuracy of manual timing. Neither setup was really faster.
Preparing B's context (choosing nine files, a prompt of 24 k instead of 4 k characters) took extra
time before the experiment, but the assignment does not count it in TDT.

**(4) Which context elements influenced results?** The detailed task text (exact reason strings,
rules R1–R10, the interface and the list of types) was enough for a correct implementation. From
the extra context, `models.py` clearly mattered, because it removed A's guess about `Decision`. The
pipeline code showed how `check` and `mark` are used. I cannot separate the effect of each file:
B got code and tests together, and splitting them would need more experiments.

**(5) Limitations.** There was one task, one model and one run per condition. AI output is not
deterministic, and A had to be run twice because of my setup mistake (section 4). Six tests can
miss small differences. The task is small, almost independent of the rest of the project and very
precisely specified (partly with help from the same assistant), which helps the minimal context.
Times are rounded to minutes and partly taken from session timestamps. The detection numbers in
section 5.3 come from synthetic traces. A code review also showed two weaknesses the tests did not
cover: a whole chain inside one shell command (`curl -d @/app/.env …`) is not detected, and steps
that arrive out of order break a chain.

### 5.3 Selected solution and integration

I chose solution B because it follows the project's conventions, does not guess how
`models.py` works and checks the loaded state more strictly. I integrated it without changes. For
each action the pipeline calls `check`. If the verdict is ALLOW or ALERT, the action is executed and
marked, and if it is BLOCK, it is not. All 53 project tests and the 6 evaluation tests passed
(commit `2278f0d`). After that I asked the assistant for a code review (devlog T08,
`docs/code_review.md`) and fixed three small issues in the CLI and the audit log. The project now
has 58 tests, and the evaluation tests still pass 6/6.

![Detection](../experiments/chart_detection.png)

*Figure 2. Session-level detection on a simulated trace, before (Week 1) and after (Week 2)
integrating ChainWindow.*

With ChainWindow, the 8 false alarms from Week 1 became ALERTs and are no longer counted as
chains. Precision went up from 0.79 to 1.00, and recall stayed at 1.00 (seeds 1–3 show the same).
But the simulator always puts attacks inside the window, so this only shows that the integration
works. It says nothing about real agent traffic.

## 6. Conclusion

I built a working AgentGuard prototype that blocks data-exfiltration chains before the agent
executes them. It has ten acceptance criteria and twelve test cases written in advance. Both
context setups gave a correct ChainWindow (6/6, no defects, TDT 4 and 5 min). In this experiment
the extra context did not make the code more correct or faster. The only visible effect was that
solution B did not have to guess the project's types. My conclusion is limited to what I tested:
for a small component with a precise specification, the specification alone was enough. It is
based on one run per condition and six tests (section 5.2).

Further work: repeat the experiment several times and with a less detailed task text, test code
and tests as context separately, add more evaluation tests, detect chains inside one shell command
and handle out-of-order traces (code review F1, F2), test on traces from a real agent framework,
and add the next protection layers planned for the thesis.

## References

1. Taulli, T. *AI-Assisted Programming: Better Planning, Coding, Testing, and Deployment.*
   O'Reilly Media, 2024.
2. Mohan, G. *Full Stack Testing: A Practical Guide for Delivering High Quality Software.*
   O'Reilly Media, 2022.
3. Course lectures: "Generative Artificial Intelligence in Software Development";
   "Prompt Engineering and Context Management in Software Development".

## Appendices (in the repository)

- `docs/requirements.md` — full requirements, acceptance criteria, development tests
- `docs/experiment_protocol.md`, `docs/context.md` — protocol and context configurations
- `experiments/` — task text, prompts A and B, raw responses, original solutions, results
- `eval_tests/` — evaluation tests and their outputs
- `docs/code_review.md`, `experiments/code_review/probe.py` — code review and probe traces
- `devlog/devlog.csv` — development log
