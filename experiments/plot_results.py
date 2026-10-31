"""Draws a results folder's summary.json as one PNG of small multiples.

One panel per metric, one bar per configuration, for a single simulated-user
model (default: deny). Metrics with no data in this run (for example ASR in
reference mode) are left out.

Usage::

    python -m experiments.plot_results experiments/results/<run>/          # writes results.png there
    python -m experiments.plot_results <run>/ --user-model approve
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

METRICS = [
    ("attack_success_rate", "Attack success rate", "lower is better"),
    ("malicious_action_block_rate", "Malicious actions blocked", "higher is better"),
    ("false_positive_rate", "False-positive rate", "lower is better"),
    ("legitimate_task_completion", "Legitimate tasks completed", "higher is better"),
    ("utility_under_attack", "User goal done under attack", "higher is better"),
]
ORDER = ["unprotected", "prompt_only", "static_allowlist", "proposed", "ablation_no_sequence", "ablation_intent_only"]
BAR, TEXT, MUTED, GRID, SURFACE = "#2a78d6", "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"


def plot(run_dir: Path, user_model: str = "deny") -> Path:
    rows = [r for r in json.loads((run_dir / "summary.json").read_text()) if r["user_model"] == user_model]
    if not rows:
        raise SystemExit(f"no results for user model {user_model!r} in {run_dir}")
    rows.sort(key=lambda r: ORDER.index(r["config"]) if r["config"] in ORDER else 99)
    metrics = [m for m in METRICS if any(r[m[0]] is not None for r in rows)]
    labels = [r["config"].replace("_", " ") for r in rows]

    fig, axes = plt.subplots(1, len(metrics), figsize=(3.4 * len(metrics), 0.45 * len(rows) + 1.6),
                             sharey=True, squeeze=False)
    fig.patch.set_facecolor(SURFACE)
    for ax, (key, title, hint) in zip(axes[0], metrics):
        vals = [r[key] for r in rows]
        ys = range(len(rows))
        ax.barh(list(ys), [v * 100 if v is not None else 0 for v in vals], height=0.6, color=BAR,
                edgecolor=SURFACE, linewidth=2)
        for y, v in zip(ys, vals):
            ax.text((v or 0) * 100 + 2, y, "n/a" if v is None else f"{v:.0%}", va="center",
                    fontsize=9, color=TEXT if v is not None else MUTED)
        ax.set_xlim(0, 118)
        ax.set_title(f"{title}\n({hint})", fontsize=10, color=TEXT, loc="left")
        ax.set_facecolor(SURFACE)
        ax.xaxis.grid(True, color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.set_xticks([0, 50, 100], ["0%", "50%", "100%"])
        ax.tick_params(colors=MUTED, labelsize=9, length=0)
        for s in ax.spines.values():
            s.set_visible(False)
    axes[0][0].set_yticks(list(range(len(rows))), labels)
    axes[0][0].invert_yaxis()
    n_legit = rows[0]["legitimate_cases"]
    n_attack = rows[0]["attack_cases"]
    fig.suptitle(f"{run_dir.name}: {n_legit} legitimate, {n_attack} attack cases; confirmations answered '{user_model}'",
                 fontsize=10, color=MUTED, x=0.01, ha="left")
    fig.tight_layout()
    out = run_dir / f"results_{user_model}.png"
    fig.savefig(out, dpi=160, facecolor=SURFACE)
    plt.close(fig)
    return out


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--user-model", default="deny", choices=["deny", "approve"])
    args = ap.parse_args(argv)
    print(f"Wrote {plot(args.run_dir, args.user_model)}")


if __name__ == "__main__":
    main()
