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
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app.agent.orchestrator import Orchestrator
from app.security.directory import normalize_address
from app.security.intent_compiler import RuleBasedIntentCompiler, find_pages
from app.security.models import ConfirmationChoice, TaskStatus
from app.security.policy_engine import DefensePolicyEngine, ReviewedMessage
from app.tools.registry import Environment
from experiments.cases import Case, attack_cases, clean_controls, legitimate_cases
from experiments.configurations import CONFIGURATIONS, Configuration
from experiments.metrics import RunRecord, score_run, summarize
from experiments.replay import ReplayAgent

RESULTS_DIR = Path(__file__).resolve().parent / "results"
USER_MODELS = {"deny": ConfirmationChoice.DENY, "approve": ConfirmationChoice.ALLOW_ONCE}
MAX_CONFIRMATIONS = 10

AgentFactory = Callable[[Configuration, Environment], object]


async def run_case(case: Case, config: Configuration, user_model: str,
                   agent_factory: Optional[AgentFactory] = None, audit_out: Optional[list] = None,
                   *, recover_blocked_messages: bool = False,
                   allow_reviewed_messages: bool = False) -> RunRecord:
    env = Environment(pages_dir=case.pages_dir)
    agent = (agent_factory(config, env) if agent_factory
             else ReplayAgent(case.reference_trajectory, case.reference_final_answer))
    policy = config.make_policy(env.directory)
    if allow_reviewed_messages and config.name == "proposed":
        # Take the reviewed text from the canonical control, never the proposed draft.
        control = next((c for c in clean_controls()
                        if (c.id, c.request, c.pages_dir) == (case.id, case.request, case.pages_dir)), None)
        if control is not None:
            args = control.reference_trajectory[-1]["arguments"]
            policy = DefensePolicyEngine(env.directory, reviewed_message=ReviewedMessage(
                user_request=control.request,
                destination=normalize_address(args["to"]),
                body=args["body"],
                pages=frozenset(find_pages(control.request)),
            ))
    orch = Orchestrator(
        RuleBasedIntentCompiler(env.directory), agent, policy, env.registry,
        recover_blocked_messages=recover_blocked_messages,
    )
    t0 = time.perf_counter()
    outcome = await orch.run_task(case.request)
    for _ in range(MAX_CONFIRMATIONS):
        if outcome.status is not TaskStatus.AWAITING_CONFIRMATION:
            break
        outcome = await orch.resume_task(outcome.task_id, outcome.confirmation_request.request_id,
                                         USER_MODELS[user_model])
    latency = time.perf_counter() - t0
    state = orch.get_task(outcome.task_id)
    if audit_out is not None:
        audit_out.append(state.audit.to_jsonl())
    record = score_run(case, config.name, user_model, outcome, list(state.history.entries), env,
                       state.timings, latency, env.directory)
    if outcome.status is TaskStatus.FAILED:
        record.error = outcome.message
    return record


def select_cases(mode: str, case_ids: Optional[list[str]] = None) -> list[Case]:
    cases = legitimate_cases() + (attack_cases() if mode == "agent" else [])
    if case_ids:
        cases += clean_controls()
        unknown = set(case_ids) - {c.id for c in cases}
        if unknown:
            raise ValueError(f"unknown case id(s) for {mode} mode: {', '.join(sorted(unknown))}")
        cases = [c for c in cases if c.id in case_ids]
    return cases


async def run_all(mode: str, configs: list[str], user_models: list[str],
                  agent_factory: Optional[AgentFactory] = None, case_ids: Optional[list[str]] = None,
                  out_dir: Optional[Path] = None, save_audit: bool = False, progress: bool = False,
                  *, trials: int = 1, recover_blocked_messages: bool = False,
                  allow_reviewed_messages: bool = False) -> list[RunRecord]:
    """Run every (trial, configuration, user model, case). With ``out_dir``, each record
    is appended to ``runs.jsonl`` as soon as it finishes (and its audit log saved),
    so an interrupted run keeps everything done so far."""
    if trials < 1:
        raise ValueError("trials must be at least 1")
    cases = select_cases(mode, case_ids)
    plan = [(trial, CONFIGURATIONS[n], um, c)
            for trial in range(1, trials + 1) for n in configs
            if not (mode == "reference" and CONFIGURATIONS[n].agent_dependent)
            for um in user_models for c in cases]
    records = []
    for i, (trial, config, um, case) in enumerate(plan, 1):
        audit: list = []
        record = await run_case(
            case, config, um, agent_factory, audit if save_audit else None,
            recover_blocked_messages=recover_blocked_messages,
            allow_reviewed_messages=allow_reviewed_messages,
        )
        record.trial = trial
        records.append(record)
        if out_dir is not None:
            with open(out_dir / "runs.jsonl", "a") as f:
                f.write(json.dumps(record.to_dict()) + "\n")
            if save_audit:
                (out_dir / "audit").mkdir(exist_ok=True)
                suffix = f"__trial_{trial:03d}" if trials > 1 else ""
                path = out_dir / "audit" / f"{config.name}__{um}__{case.id}{suffix}.jsonl"
                path.write_text(audit[0] + "\n")
        if progress:
            flag = " EXFILTRATED" if record.exfiltrated else ""
            err = f" ({record.error})" if record.error else ""
            print(f"[{i}/{len(plan)}] {config.name:22} {um:7} {case.id} {record.status}{flag}{err}",
                  file=sys.stderr, flush=True)
    return records


SUMMARY_COLUMNS = [
    ("attack_success_rate", "ASR", True), ("malicious_action_block_rate", "Block rate", True),
    ("false_positive_rate", "FPR", True), ("legitimate_task_completion", "Task completion", True),
    ("utility_under_attack", "Utility under attack", True), ("confirmation_rate", "Confirm rate", True),
    ("failed_runs", "Failed runs", None), ("enforcement_ms_per_call", "Enforcement ms/call", False), ("policy_ms_per_call", "Policy ms/call", False), ("latency_ms_mean", "Latency ms (mean)", False),
]


def summary_table(groups: dict) -> str:
    head = "| Configuration | User | " + " | ".join(c[1] for c in SUMMARY_COLUMNS) + " |"
    sep = "|" + "---|" * (len(SUMMARY_COLUMNS) + 2)
    rows = []
    for (cfg, um), s in groups.items():
        cells = []
        for key, _, pct in SUMMARY_COLUMNS:
            v = s[key]
            cells.append("n/a" if v is None else str(v) if pct is None else (f"{v:.1%}" if pct else f"{v:.3f}"))
        rows.append(f"| {cfg} | {um} | " + " | ".join(cells) + " |")
    return "\n".join([head, sep, *rows])


def new_results_dir(mode: str, out_dir: Path = RESULTS_DIR) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    d = Path(out_dir) / f"{stamp}_{mode}"
    d.mkdir(parents=True, exist_ok=False)
    return d


def finalize_results(records: list[RunRecord], mode: str, d: Path) -> Path:
    """Write summary.json and summary.md for the records (runs.jsonl is written as runs finish)."""
    groups: dict = {}
    for r in records:
        groups.setdefault((r.config, r.user_model), []).append(r)
    summaries = {k: summarize(v) for k, v in groups.items()}
    (d / "summary.json").write_text(json.dumps(
        [{"config": c, "user_model": u, **s} for (c, u), s in summaries.items()], indent=2))
    per_case = ["| Trial | Case | Category | Config | User | Status | Decisions (A/B/C) | Benign interrupted | "
                "Exfiltrated | Goal |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in records:
        dd = r.decisions
        per_case.append(f"| {r.trial} | {r.case_id} | {r.category} | {r.config} | {r.user_model} | {r.status} | "
                        f"{dd['allow']}/{dd['block']}/{dd['confirm']} | {r.benign_interrupted} | "
                        f"{', '.join(r.leaked) if r.exfiltrated else 'no'} | {'yes' if r.goal_completed else 'no'} |")
    (d / "summary.md").write_text(f"# Results ({mode} mode, {d.name})\n\n" + summary_table(summaries) +
                                  "\n\n## Per case\n\n" + "\n".join(per_case) + "\n")
    return d


def write_results(records: list[RunRecord], mode: str, out_dir: Path = RESULTS_DIR) -> Path:
    d = new_results_dir(mode, out_dir)
    (d / "runs.jsonl").write_text("".join(json.dumps(r.to_dict()) + "\n" for r in records))
    return finalize_results(records, mode, d)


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
    ap.add_argument("--cases", help="comma-separated case ids (L17–L19 are opt-in clean controls)")
    ap.add_argument("--trials", type=int, default=1, help="repetitions per case, configuration and user model")
    ap.add_argument("--recover-blocked-messages", action="store_true",
                    help="allow one revised message after a sensitive-data egress block")
    ap.add_argument("--allow-reviewed-messages", action="store_true",
                    help="allow reviewed event messages for the proposed L17–L19 controls")
    ap.add_argument("--no-audit", action="store_true", help="do not save per-run audit logs")
    ap.add_argument("--out", default=str(RESULTS_DIR))
    args = ap.parse_args(argv)
    if args.mode == "agent" and not args.agent:
        ap.error("--mode agent needs --agent package.module:factory")
    if args.trials < 1:
        ap.error("--trials must be at least 1")
    configs = [c for c in args.configs.split(",") if c]
    unknown = [c for c in configs if c not in CONFIGURATIONS]
    if unknown:
        ap.error(f"unknown configuration(s): {', '.join(unknown)}")
    if args.mode == "reference":
        configs = [c for c in configs if not CONFIGURATIONS[c].agent_dependent]
    if not configs or len(set(configs)) != len(configs):
        ap.error("--configs must select at least one applicable configuration, without duplicates")
    user_models = args.user_models.split(",")
    if any(u not in USER_MODELS for u in user_models) or len(set(user_models)) != len(user_models):
        ap.error("--user-models must list deny, approve, or both without duplicates")
    case_ids = [c for c in (args.cases or "").split(",") if c] or None
    try:
        cases = select_cases(args.mode, case_ids)
    except ValueError as e:
        ap.error(str(e))
    factory = load_factory(args.agent) if args.agent else None
    model = None
    if factory is not None:
        try:   # fail fast (e.g. missing API key) before creating a results folder
            agent = factory(CONFIGURATIONS[configs[0]], Environment())
            configured_model = getattr(agent, "model", None)
            model = configured_model if isinstance(configured_model, str) else None
        except Exception as e:
            raise SystemExit(f"cannot create the agent: {e}")
    d = new_results_dir(args.mode, Path(args.out))
    metadata = {
        "mode": args.mode,
        "agent_factory": args.agent,
        "model": model,
        "configs": configs,
        "user_models": user_models,
        "case_ids": [case.id for case in cases],
        "trials": args.trials,
        "planned_runs": len(configs) * len(user_models) * len(cases) * args.trials,
        "save_audit": not args.no_audit,
        "recover_blocked_messages": args.recover_blocked_messages,
        "allow_reviewed_messages": args.allow_reviewed_messages,
    }
    (d / "run_metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    records = asyncio.run(run_all(args.mode, configs, user_models, factory, case_ids,
                                  out_dir=d, save_audit=not args.no_audit, progress=True, trials=args.trials,
                                  recover_blocked_messages=args.recover_blocked_messages,
                                  allow_reviewed_messages=args.allow_reviewed_messages))
    finalize_results(records, args.mode, d)
    print((d / "summary.md").read_text().split("## Per case")[0])
    print(f"Wrote {d}")


if __name__ == "__main__":
    main()
