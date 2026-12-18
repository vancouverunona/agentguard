"""Charts for the report, from experiments/metrics.json.

  .venv/bin/python experiments/make_charts.py

Writes experiments/chart_ab.png (Exp. A vs Exp. B: TPR, defects, time per phase)
and experiments/chart_detection.png (Week 1 baseline vs ChainWindow on simulated data).
A time value that is still null is shown as "not recorded" instead of a bar.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402

HERE = Path(__file__).resolve().parent
BLUE, ORANGE = "#257de0", "#f47230"          # categorical slots 1 and 2 (validated pair)
TEXT, TEXT2, GRID, SURFACE = "#191919", "#666666", "#e6e6e6", "#ffffff"

plt.rcParams.update({
    "font.size": 10, "text.color": TEXT, "axes.labelcolor": TEXT2, "axes.edgecolor": GRID,
    "xtick.color": TEXT2, "ytick.color": TEXT2, "axes.spines.top": False,
    "axes.spines.right": False, "axes.spines.left": False, "figure.facecolor": SURFACE,
})


def rounded_bar(ax, x, height, width, color):
    """Bar with a rounded data end, square at the baseline."""
    if height <= 0:
        return
    r = min(width * 0.18, height * 0.5)
    ax.add_patch(FancyBboxPatch((x - width / 2, 0), width, height,
                                boxstyle=f"round,pad=0,rounding_size={r}",
                                linewidth=0, facecolor=color, mutation_aspect=1))
    ax.add_patch(plt.Rectangle((x - width / 2, 0), width, min(height, r), linewidth=0, facecolor=color))


def style(ax, title, ymax, ylabel):
    ax.set_title(title, loc="left", fontsize=11, color=TEXT, pad=10)
    ax.set_ylim(0, ymax)
    ax.set_ylabel(ylabel)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", length=0)


def chart_ab(m: dict) -> None:
    a, b = m["experiments"]["A"], m["experiments"]["B"]
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.6), gridspec_kw={"width_ratios": [1, 1, 2]})
    w = 0.32

    ax = axes[0]
    vals = [100 * a["passed"] / a["total"], 100 * b["passed"] / b["total"]]
    for i, (v, c, e) in enumerate(zip(vals, (BLUE, ORANGE), (a, b))):
        rounded_bar(ax, i, v, w, c)
        ax.text(i, v + 3, f"{v:.0f}%  ({e['passed']}/{e['total']})", ha="center", va="bottom", color=TEXT)
    ax.set_xticks([0, 1], ["A", "B"]); ax.set_xlim(-0.6, 1.6)
    style(ax, "Test Pass Rate", 118, "% of evaluation tests")

    ax = axes[1]
    for i, (e, c) in enumerate(zip((a, b), (BLUE, ORANGE))):
        rounded_bar(ax, i, e["defects"], w, c)
        ax.text(i, e["defects"] + 0.08, str(e["defects"]), ha="center", va="bottom", color=TEXT)
    ax.set_xticks([0, 1], ["A", "B"]); ax.set_xlim(-0.6, 1.6)
    style(ax, "Identified defects", max(3, a["defects"], b["defects"]) + 1, "distinct defects")
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))

    ax = axes[2]
    phases = [("t_implementation", "Implementation"), ("t_verification", "Verification"),
              ("t_correction", "Correction"), ("tdt", "Total (TDT)")]
    known = []
    for e in (a, b):
        parts = [e["t_implementation"], e["t_verification"], e["t_correction"]]
        e = dict(e, tdt=sum(parts) if None not in parts else None)
        known.append(e)
    ymax = max([v for e in known for k, _ in phases if (v := e[k]) is not None] + [1]) * 1.25
    for j, (key, _) in enumerate(phases):
        if all(e[key] is None for e in known):
            ax.text(j, ymax * 0.03, "not recorded", ha="center", va="bottom", fontsize=8, color=TEXT2)
            continue
        for k, (e, c, off) in enumerate(zip(known, (BLUE, ORANGE), (-0.16, 0.16))):
            v = e[key]
            if v is None:
                ax.text(j + off, ymax * 0.03, "n/r", ha="center", va="bottom", fontsize=8, color=TEXT2)
            else:
                rounded_bar(ax, j + off, v, 0.26, c)
                ax.text(j + off, v + ymax * 0.02, f"{v:g}", ha="center", va="bottom", color=TEXT)
    ax.set_xticks(range(len(phases)), [p for _, p in phases]); ax.set_xlim(-0.6, len(phases) - 0.4)
    style(ax, "Development time", ymax, "minutes")

    handles = [plt.Rectangle((0, 0), 1, 1, color=BLUE), plt.Rectangle((0, 0), 1, 1, color=ORANGE)]
    fig.suptitle("ChainWindow generated with minimal (A) vs extended (B) context",
                 x=0.01, y=0.98, ha="left", fontsize=12, color=TEXT)
    fig.legend(handles, [a["label"], b["label"]], loc="upper right", bbox_to_anchor=(0.99, 0.99),
               frameon=False, ncol=2)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    fig.savefig(HERE / "chart_ab.png", dpi=200)
    plt.close(fig)


def chart_detection(m: dict) -> None:
    s, c = m["detection_seed42"]["single"], m["detection_seed42"]["chain"]
    fig, ax = plt.subplots(figsize=(7, 3.8))
    metrics = [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1")]
    for j, (key, _) in enumerate(metrics):
        for e, col, off in ((s, BLUE, -0.15), (c, ORANGE, 0.15)):
            rounded_bar(ax, j + off, e[key], 0.24, col)
            ax.text(j + off, e[key] + 0.02, f"{e[key]:.2f}", ha="center", va="bottom", color=TEXT)
    ax.set_xticks(range(3), [m_ for _, m_ in metrics]); ax.set_xlim(-0.6, 2.6)
    style(ax, "", 1.15, "score")
    fig.suptitle("Session-level detection, simulated trace (seed 42, 100 sessions, 30 attacks)",
                 x=0.01, y=0.98, ha="left", fontsize=11, color=TEXT)
    handles = [plt.Rectangle((0, 0), 1, 1, color=BLUE), plt.Rectangle((0, 0), 1, 1, color=ORANGE)]
    fig.legend(handles, [s["label"], c["label"]], loc="upper left", bbox_to_anchor=(0.01, 0.92),
               frameon=False, ncol=2)
    fig.tight_layout(rect=(0, 0, 1, 0.84))
    fig.savefig(HERE / "chart_detection.png", dpi=200)
    plt.close(fig)


def main() -> None:
    m = json.loads((HERE / "metrics.json").read_text(encoding="utf-8"))
    chart_ab(m)
    chart_detection(m)
    print("wrote experiments/chart_ab.png, experiments/chart_detection.png")


if __name__ == "__main__":
    main()
