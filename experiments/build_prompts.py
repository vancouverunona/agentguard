"""Build the exact prompts for Exp. A and Exp. B.

A = experiments/task.md only.
B = the same task text + project files taken from the starting commit (git show <commit>:<path>),
    so the context is exactly the Week 1 prototype, whatever changed in the working tree since.
    Only change: README lines mentioning the hidden evaluation tests are removed (see
    strip_eval_mentions), so that neither session learns that such tests exist.

Usage:  python3 experiments/build_prompts.py [commit]      (default: a08d019)
Writes: experiments/A_minimal/prompt_full.md, experiments/B_extended/prompt_full.md
Prints the SHA-256 of the task text, which must be identical in both prompts.
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTEXT_FILES = [
    "README.md",
    "agentguard/models.py",
    "agentguard/classifier.py",
    "agentguard/audit_log.py",
    "agentguard/pipeline.py",
    "agentguard/cli.py",
    "config/policy.json",
    "data/samples/example_trace.jsonl",
    "tests/dev/test_dev.py",
]
LANG = {".py": "python", ".json": "json", ".jsonl": "json", ".md": "markdown"}


def git_show(commit: str, path: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), "show", f"{commit}:{path}"],
                          check=True, capture_output=True, text=True).stdout


def strip_eval_mentions(readme: str) -> str:
    """README: drop the 'Experimental integrity' section and every line naming eval_tests,
    so that B is not told that hidden evaluation tests exist (A is not told either)."""
    out, skipping = [], False
    for line in readme.splitlines():
        if line.startswith("## "):
            skipping = line.strip() == "## Experimental integrity"
        if skipping or "eval_tests" in line:
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def main() -> None:
    commit = sys.argv[1] if len(sys.argv) > 1 else "a08d019"
    task = (ROOT / "experiments" / "task.md").read_text(encoding="utf-8")
    if "eval_tests" in task:
        raise SystemExit("task text must not mention evaluation tests")

    (ROOT / "experiments" / "A_minimal" / "prompt_full.md").write_text(task, encoding="utf-8")

    parts = [task, "\n---\n\n# Project context\n\n"
                   f"The following files of the existing project (commit {commit}) are provided as context.\n"]
    for path in CONTEXT_FILES:
        if path.startswith("eval_tests"):
            raise SystemExit("evaluation tests must never be part of the context")
        body = git_show(commit, path)
        if path == "README.md":
            body = strip_eval_mentions(body)
        fence = "````" if "```" in body else "```"
        parts.append(f"\n## `{path}`\n\n{fence}{LANG.get(Path(path).suffix, '')}\n{body.rstrip()}\n{fence}\n")
    (ROOT / "experiments" / "B_extended" / "prompt_full.md").write_text("".join(parts), encoding="utf-8")

    digest = hashlib.sha256(task.encode("utf-8")).hexdigest()
    print(f"task text SHA-256: {digest}")
    print("A:", len(task), "chars;  B:", len("".join(parts)), "chars;  context files:", len(CONTEXT_FILES))


if __name__ == "__main__":
    main()
