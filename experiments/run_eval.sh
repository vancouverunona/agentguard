#!/usr/bin/env bash
# Run the evaluation tests against one ChainWindow solution, then restore the Week 1 stub.
#
#   experiments/run_eval.sh A_minimal            # original solution  (experiments/A_minimal/solution/)
#   experiments/run_eval.sh B_extended fixed     # corrected solution (experiments/B_extended/solution_fixed/)
#
# Output is shown on screen and saved to eval_tests/results/<exp>_<variant>.txt
# (inside eval_tests/, so it is never shown to the AI assistant).
set -uo pipefail
EXP="${1:?usage: run_eval.sh A_minimal|B_extended [original|fixed]}"
VARIANT="${2:-original}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
case "$VARIANT" in
  original) SRC="$ROOT/experiments/$EXP/solution/chain_window.py" ;;
  fixed)    SRC="$ROOT/experiments/$EXP/solution_fixed/chain_window.py" ;;
  *) echo "variant must be 'original' or 'fixed'" >&2; exit 2 ;;
esac
[ -f "$SRC" ] || { echo "not found: $SRC" >&2; exit 2; }

TARGET="$ROOT/agentguard/chain_window.py"
restore() { git -C "$ROOT" checkout -- agentguard/chain_window.py; }
trap restore EXIT

cp "$SRC" "$TARGET"
mkdir -p "$ROOT/eval_tests/results"
OUT="$ROOT/eval_tests/results/${EXP}_${VARIANT}.txt"
{ echo "solution: ${SRC#$ROOT/}"; echo "sha256:   $(shasum -a 256 "$SRC" | cut -d' ' -f1)"; echo "date:     $(date '+%Y-%m-%d %H:%M')"; echo; } > "$OUT"
"$ROOT/.venv/bin/python" -m pytest "$ROOT/eval_tests" -v -p no:cacheprovider 2>&1 | tee -a "$OUT"
echo
echo "saved to ${OUT#$ROOT/}"
