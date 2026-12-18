# Comparative results

Evaluation: ET-1…ET-6 (`eval_tests/`), run with `experiments/run_eval.sh` on the original,
uncorrected solutions (commit 48bc145). Time values: measured by the author.

| Metric | Exp. A (minimal) | Exp. B (extended) |
|--------|-----------------:|------------------:|
| Total evaluation tests | 6 | 6 |
| Number of passed tests | 6 | 6 |
| Number of failed tests | 0 | 0 |
| Test Pass Rate, % | 100.0 (6/6) | 100.0 (6/6) |
| Number of identified defects | 0 | 0 |
| Implementation time, min | TODO | TODO |
| Verification time, min | TODO | TODO |
| Correction time, min | 0 | 0 |
| Total Development Time, min | TODO | TODO |

TPR = N_passed / N_total × 100%  ·  TDT = T_impl + T_verif + T_corr

Additional check (not part of the evaluation suite): both original solutions also pass all
47 project tests (prototype tests + DT-1…DT-6).

## Observations beyond the metrics

- **A** stated in its response that it had not seen `agentguard/models.py` and *assumed* that
  `Decision` accepts its fields as keyword arguments. The assumption happened to be right
  (`Decision` is a dataclass). **B** saw the project code and used the project's conventions
  (relative import, positional `Decision(...)` as in `pipeline.py`).
- Both solutions chose the same design: three integers per session, JSON state with a SHA-256
  header, temp file + `os.replace`. A adds a format marker in the header; B additionally fsyncs
  the directory and rejects states in which a read and an encode share a step.
- Hypothesis H0 (no difference in TPR or ND) is supported for this task, model and test suite.

## Selected solution: B

Equal on all measured metrics; B was selected because it follows the project's conventions
(relative import, exported reason constants, call style of `Decision`), does not rely on an
assumption about `models.py`, and validates loaded state more strictly. Integrated as
`agentguard/chain_window.py` (unchanged copy of `B_extended/solution/chain_window.py`).

## Effect of ChainWindow on detection (simulated data)

Same trace, two decision modes (`agentguard scan --mode single|chain`).
Session counts as detected: single — any ALERT/BLOCK; chain — any BLOCK.

| Data | Mode | Precision | Recall | F1 |
|------|------|----------:|-------:|---:|
| seed 42, 100 sessions | single (Week 1) | 0.789 | 1.000 | 0.882 |
| seed 42, 100 sessions | chain (Week 2) | 1.000 | 1.000 | 1.000 |
| seed 1, 200 sessions | single / chain | 0.769 / 1.000 | 1.000 / 1.000 | 0.870 / 1.000 |
| seed 2, 200 sessions | single / chain | 0.833 / 1.000 | 1.000 / 1.000 | 0.909 / 1.000 |
| seed 3, 200 sessions | single / chain | 0.769 / 1.000 | 1.000 / 1.000 | 0.870 / 1.000 |

Caveat: the simulator generates chains with at most 5 steps between read and exfil and benign
"noise" only without a preceding read, so perfect chain-mode scores are expected by
construction. They show that the integration works, not how the detector performs on real
agent traffic.

Final version (commit 1c781c9, solution B integrated): evaluation tests re-run by the author → 6/6 passed.

Charts: `experiments/chart_ab.png`, `experiments/chart_detection.png` (`make_charts.py`, data in `metrics.json`).
