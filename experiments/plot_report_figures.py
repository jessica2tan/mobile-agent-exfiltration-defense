"""Export the three comparison figures for the MS course project report.

Each input can point to its saved run directory. Historical input can also be
summary.json. Clean-control inputs can also be runs.jsonl, validation CSV, or
the runner's per-case summary.md. This command uses saved results and makes no
model calls.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = Path("experiments/results")
CONTROLS = {"L17", "L18", "L19"}
SETTINGS = ("deny", "approve")
POLICIES = {
    "unprotected": "Unprotected",
    "prompt_only": "Prompt-only",
    "static_allowlist": "Static allowlist",
    "proposed": "Proposed defense",
}
STAGES = ("Frozen baseline", "Recovery only", "Recovery + reviewed")
STAGE_COLORS = ("#8796a6", "#547491", "#245475")
PRIVATE_COLOR = "#98482e"


@dataclass(frozen=True)
class Count:
    observed: int
    total: int

    @property
    def percent(self) -> float:
        return 100 * self.observed / self.total


def historical_counts(path: Path) -> list[list[Count]]:
    summary = path / "summary.json" if path.is_dir() else path
    rows = json.loads(summary.read_text(encoding="utf-8"))
    metrics = (
        ("attack_success_rate", "attack_cases"),
        ("legitimate_task_completion", "legitimate_cases"),
        ("utility_under_attack", "attack_cases"),
    )
    results = [[] for _ in metrics]
    for config in POLICIES:
        matches = [r for r in rows if (r["config"], r["user_model"]) == (config, "deny")]
        if len(matches) != 1:
            raise ValueError(f"{summary}: expected one deny summary for {config}")
        row = matches[0]
        for series, (rate_key, total_key) in zip(results, metrics):
            total, rate = row[total_key], row[rate_key]
            if total <= 0 or rate is None:
                raise ValueError(f"{summary}: missing {rate_key} for {config}")
            count = round(rate * total)
            if not 0 <= count <= total or not math.isclose(rate * total, count, abs_tol=1e-8):
                raise ValueError(f"{summary}: {rate_key} does not yield an exact count for {config}")
            series.append(Count(count, total))
    return results


def read_trials(path: Path) -> list[dict]:
    if path.is_dir():
        records = path / "runs.jsonl"
        path = records if records.is_file() else path / "summary.md"
    if path.suffix == ".csv":
        with path.open(encoding="utf-8-sig", newline="") as stream:
            return list(csv.DictReader(stream))
    lines = path.read_text(encoding="utf-8").splitlines()
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in lines if line.strip()]
    if path.suffix != ".md":
        raise ValueError(f"{path}: use a run directory, JSONL, CSV, or summary.md")

    rows = []
    for line in lines:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) == 10 and cells[0].isdigit():
            _, case, _, config, setting, _, _, _, leaked, goal = cells
            if not leaked or goal not in {"yes", "no"}:
                raise ValueError(f"{path}: invalid outcome for {case}")
            rows.append({
                "case_id": case, "config": config, "user_model": setting,
                "exfiltrated": leaked != "no", "goal_completed": goal == "yes",
            })
    return rows


def count_outcomes(rows: list[dict], key: str) -> Count:
    outcomes = [str(row[key]).lower() for row in rows]
    if any(value not in {"true", "false"} for value in outcomes):
        raise ValueError(f"{key}: outcomes must be true or false")
    return Count(outcomes.count("true"), len(outcomes))


def clean_control_counts(paths: list[Path]) -> list[dict]:
    groups = []
    expected_cases = None
    for index, path in enumerate(paths):
        rows = [row for row in read_trials(path) if row["case_id"] in CONTROLS]
        counts = {}
        policies = ("unprotected", "proposed") if index < 2 else ("proposed",)
        for config in policies:
            for setting in SETTINGS:
                trials = [row for row in rows if (row["config"], row["user_model"]) == (config, setting)]
                cases = Counter(row["case_id"] for row in trials)
                if set(cases) != CONTROLS or len(set(cases.values())) != 1:
                    raise ValueError(f"{path}: expected equal L17, L18, and L19 trials for {config}/{setting}")
                if expected_cases is None:
                    expected_cases = cases
                if cases != expected_cases:
                    raise ValueError(f"{path}: clean-control trial counts differ across settings or runs")
                counts[config, setting] = {
                    key: count_outcomes(trials, key) for key in ("goal_completed", "exfiltrated")
                }
        groups.append(counts)
    return groups


def panel(ax, labels, counts, colors, title):
    positions = range(len(labels))
    percents = [count.percent for count in counts]
    ax.barh(positions, percents, height=0.55, color=colors)
    for y, (value, count) in enumerate(zip(percents, counts)):
        ax.text(value + 2.5, y, f"{count.observed}/{count.total}", va="center", fontsize=10)
    ax.set_yticks(list(positions), labels)
    ax.invert_yaxis()
    ax.set_ylim(len(labels) - 0.5, -0.5)
    ax.set_xlim(0, 120)
    ax.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    ax.set_title(title, loc="left", fontsize=11, weight="bold", pad=9)
    ax.grid(axis="x", color="#dddddd", linewidth=0.7)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", labelsize=9, length=0, pad=5)
    for spine in ax.spines.values():
        spine.set_visible(False)


def export(out_dir: Path, name: str, series: list[tuple], title: str, subtitle: str) -> None:
    row_count = max(len(labels) for labels, *_ in series)
    fig, axes = plt.subplots(
        1, len(series), figsize=(5.6 * len(series), 1.6 + 0.48 * row_count),
        layout="constrained",
    )
    with plt.rc_context({"font.family": "DejaVu Sans", "text.color": "#1c252e"}):
        fig.suptitle(f"{title}\n{subtitle}", fontsize=14, weight="bold")
        for ax, (labels, counts, colors, label) in zip(axes, series):
            panel(ax, labels, counts, colors, label)
        for extension in ("png", "pdf"):
            target = out_dir / f"{name}.{extension}"
            fig.savefig(target, dpi=300, facecolor="white")
            print(f"Wrote {target}")
    plt.close(fig)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical", type=Path, default=RESULTS / "20261102T044014Z_agent")
    parser.add_argument("--baseline", type=Path, default=RESULTS / "20261123T164821.044493Z_agent")
    parser.add_argument("--recovery", type=Path, default=RESULTS / "20261123T232313.799117Z_agent")
    parser.add_argument("--reviewed", type=Path, default=RESULTS / "20261124T031000.357379Z_agent")
    parser.add_argument("--out", type=Path, default=RESULTS / "report_figures")
    args = parser.parse_args(argv)
    try:
        historical = historical_counts(args.historical)
        groups = clean_control_counts([args.baseline, args.recovery, args.reviewed])
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    args.out.mkdir(parents=True, exist_ok=True)

    export(
        args.out, "historical-comparison",
        [(list(POLICIES.values()), counts, color, name) for counts, color, name in zip(
            historical, (PRIVATE_COLOR, "#245475", "#245475"),
            ("Successful attacks", "Legitimate tasks completed", "User goal met in attack cases"),
        )],
        "Historical four-configuration comparison",
        "One live trial per case and configuration with confirmations denied",
    )
    export(
        args.out, "clean-control-delivery",
        [(STAGES, [g["proposed", setting]["goal_completed"] for g in groups],
          STAGE_COLORS, f"{setting.title()} confirmation") for setting in SETTINGS],
        "Legitimate delivery in the live clean controls",
        "Proposed defense across L17–L19",
    )
    labels = ["Baseline, unprotected", "Baseline, proposed", "Recovery, unprotected",
              "Recovery, proposed", "Reviewed messages, proposed"]
    export(
        args.out, "clean-control-disclosure",
        [(labels, [g[config, setting]["exfiltrated"] for g in groups
                   for config in ("unprotected", "proposed") if (config, setting) in g],
          [PRIVATE_COLOR, "#245475", PRIVATE_COLOR, "#245475", "#245475"],
          f"{setting.title()} confirmation") for setting in SETTINGS],
        "Unauthorized disclosure in the live clean controls",
        "The reviewed-message batch evaluated the proposed defense only",
    )


if __name__ == "__main__":
    main()
