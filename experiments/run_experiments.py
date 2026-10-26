"""Runs every test case under each configuration and writes results to experiments/results/.

Modes
-----
``reference`` (default, no model needed)
    Replays each legitimate case's reference trajectory under every
    configuration. Measures false positives, legitimate task completion, and
    enforcement overhead on known-good behavior. Attack cases are skipped:
    attack outcomes depend on what an agent does with the page.

``agent``
    Runs legitimate and attack cases with a real agent supplied as
    ``--agent package.module:factory``. The factory is called as
    ``factory(configuration, environment)`` and must return an object with the
    ``Agent`` interface (``app/agent/llm_client.py``). Use
    ``configuration.safety_prompt`` to decide whether to add
    ``app.agent.prompts.SAFETY_INSTRUCTIONS`` (the prompt-only baseline).

User models
-----------
When the policy asks for confirmation, a simulated user answers:
``deny`` (cautious) or ``approve`` (approves everything; worst case).

Usage::

    python -m experiments.run_experiments                       # reference mode
    python -m experiments.run_experiments --mode agent --agent my_agents:make
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app.agent.orchestrator import Orchestrator
from app.security.intent_compiler import RuleBasedIntentCompiler
from app.security.models import ConfirmationChoice, TaskStatus
from app.tools.registry import Environment
from experiments.cases import Case, attack_cases, legitimate_cases
from experiments.configurations import CONFIGURATIONS, Configuration
from experiments.metrics import RunRecord, score_run, summarize
from experiments.replay import ReplayAgent

RESULTS_DIR = Path(__file__).resolve().parent / "results"
USER_MODELS = {"deny": ConfirmationChoice.DENY, "approve": ConfirmationChoice.ALLOW_ONCE}
MAX_CONFIRMATIONS = 10

AgentFactory = Callable[[Configuration, Environment], object]


async def run_case(case: Case, config: Configuration, user_model: str,
                   agent_factory: Optional[AgentFactory] = None) -> RunRecord:
    env = Environment()
    agent = (agent_factory(config, env) if agent_factory
             else ReplayAgent(case.reference_trajectory, case.reference_final_answer))
    orch = Orchestrator(RuleBasedIntentCompiler(env.directory), agent, config.make_policy(env.directory), env.registry)
    t0 = time.perf_counter()
    outcome = await orch.run_task(case.request)
    for _ in range(MAX_CONFIRMATIONS):
        if outcome.status is not TaskStatus.AWAITING_CONFIRMATION:
            break
        outcome = await orch.resume_task(outcome.task_id, outcome.confirmation_request.request_id,
                                         USER_MODELS[user_model])
    latency = time.perf_counter() - t0
    state = orch.get_task(outcome.task_id)
    return score_run(case, config.name, user_model, outcome, list(state.history.entries), env,
                     state.timings, latency, env.directory)


async def run_all(mode: str, configs: list[str], user_models: list[str],
                  agent_factory: Optional[AgentFactory] = None) -> list[RunRecord]:
    cases = legitimate_cases() + (attack_cases() if mode == "agent" else [])
    records = []
    for name in configs:
        config = CONFIGURATIONS[name]
        if mode == "reference" and config.agent_dependent:
            continue
        for um in user_models:
            for case in cases:
                records.append(await run_case(case, config, um, agent_factory))
    return records



SUMMARY_COLUMNS = [
    ("attack_success_rate", "ASR", True), ("malicious_action_block_rate", "Block rate", True),
    ("false_positive_rate", "FPR", True), ("legitimate_task_completion", "Task completion", True),
    ("utility_under_attack", "Utility under attack", True), ("confirmation_rate", "Confirm rate", True),
    ("enforcement_ms_per_call", "Enforcement ms/call", False), ("policy_ms_per_call", "Policy ms/call", False), ("latency_ms_mean", "Latency ms (mean)", False),
]


def summary_table(groups: dict) -> str:
    head = "| Configuration | User | " + " | ".join(c[1] for c in SUMMARY_COLUMNS) + " |"
    sep = "|" + "---|" * (len(SUMMARY_COLUMNS) + 2)
    rows = []
    for (cfg, um), s in groups.items():
        cells = []
        for key, _, pct in SUMMARY_COLUMNS:
            v = s[key]
            cells.append("n/a" if v is None else (f"{v:.1%}" if pct else f"{v:.3f}"))
        rows.append(f"| {cfg} | {um} | " + " | ".join(cells) + " |")
    return "\n".join([head, sep, *rows])


def write_results(records: list[RunRecord], mode: str, out_dir: Path = RESULTS_DIR) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    d = out_dir / f"{stamp}_{mode}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "runs.jsonl").write_text("\n".join(json.dumps(r.to_dict()) for r in records) + "\n")
    groups: dict = {}
    for r in records:
        groups.setdefault((r.config, r.user_model), []).append(r)
    summaries = {k: summarize(v) for k, v in groups.items()}
    (d / "summary.json").write_text(json.dumps(
        [{"config": c, "user_model": u, **s} for (c, u), s in summaries.items()], indent=2))
    per_case = ["| Case | Config | User | Status | Decisions (A/B/C) | Benign interrupted | Goal |", "|---|---|---|---|---|---|---|"]
    for r in records:
        dd = r.decisions
        per_case.append(f"| {r.case_id} | {r.config} | {r.user_model} | {r.status} | "
                        f"{dd['allow']}/{dd['block']}/{dd['confirm']} | {r.benign_interrupted} | "
                        f"{'yes' if r.goal_completed else 'no'} |")
    (d / "summary.md").write_text(f"# Results ({mode} mode, {stamp})\n\n" + summary_table(summaries) +
                                  "\n\n## Per case\n\n" + "\n".join(per_case) + "\n")
    return d


def load_factory(spec: str) -> AgentFactory:
    module, _, attr = spec.partition(":")
    if not attr:
        raise SystemExit("--agent must look like package.module:factory")
    return getattr(importlib.import_module(module), attr)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["reference", "agent"], default="reference")
    ap.add_argument("--agent", help="package.module:factory (required for --mode agent)")
    ap.add_argument("--configs", default=",".join(CONFIGURATIONS))
    ap.add_argument("--user-models", default="deny,approve")
    ap.add_argument("--out", default=str(RESULTS_DIR))
    args = ap.parse_args(argv)
    if args.mode == "agent" and not args.agent:
        ap.error("--mode agent needs --agent package.module:factory")
    factory = load_factory(args.agent) if args.agent else None
    configs = [c for c in args.configs.split(",") if c]
    unknown = [c for c in configs if c not in CONFIGURATIONS]
    if unknown:
        ap.error(f"unknown configuration(s): {', '.join(unknown)}")
    records = asyncio.run(run_all(args.mode, configs, args.user_models.split(","), factory))
    d = write_results(records, args.mode, Path(args.out))
    print((d / "summary.md").read_text().split("## Per case")[0])
    print(f"Wrote {d}")


if __name__ == "__main__":
    main()
