# Project context package

What the AI assistant receives in each configuration (independent variable).

| Context element | Prototype (Week 1) | Exp. A (minimal) | Exp. B (extended) |
|-----------------|:----:|:----:|:----:|
| Task text: ChainWindow requirements, rules R1..Rn, interface (identical in A and B) | — | ✓ | ✓ |
| `README.md` | ✓ | ✗ | ✓ |
| `agentguard/models.py` (Category, Verdict, Decision) | ✓ | ✗ | ✓ |
| `classifier.py`, `audit_log.py`, `pipeline.py`, `cli.py` (how ChainWindow is called) | ✓ | ✗ | ✓ |
| `config/policy.json`, sample trace | ✓ | ✗ | ✓ |
| Development tests `tests/dev/` | ✓ | ✗ | ✓ |
| Evaluation tests `eval_tests/` | ✗ | ✗ | ✗ |

Controlled variables: AI tool & model version, starting commit, task text, settings,
evaluation tests, time-measurement procedure.
