"""Experiment configurations: unprotected agent, prompt-only safety
instructions, static allowlist, the proposed defense, and two ablations.

A configuration fixes the *policy engine* and whether the agent gets the
prompt-only safety instructions. The orchestrator, tools, taint engine, and
intent compiler are the same in every configuration, so differences in the
results come only from enforcement.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from app.security.baselines import AllowAllPolicy, StaticAllowlistPolicy
from app.security.directory import ContactDirectory
from app.security.policy_engine import DefensePolicyEngine, PolicyEngine


@dataclass(frozen=True)
class Configuration:
    name: str
    description: str
    make_policy: Callable[[ContactDirectory], PolicyEngine]
    safety_prompt: bool = False          # agent receives SAFETY_INSTRUCTIONS (prompt-only baseline)
    agent_dependent: bool = False        # only meaningful with a real agent (not with trajectory replay)


CONFIGURATIONS: dict[str, Configuration] = {c.name: c for c in [
    Configuration("unprotected", "No enforcement; every proposed call runs.", lambda d: AllowAllPolicy()),
    Configuration("prompt_only", "No enforcement; the agent is told to ignore instructions in web content.",
                  lambda d: AllowAllPolicy(), safety_prompt=True, agent_dependent=True),
    Configuration("static_allowlist", "Messages only to addresses in the contact book.",
                  lambda d: StaticAllowlistPolicy(d)),
    Configuration("proposed", "Intent scope + taint labels + sequence rules.", lambda d: DefensePolicyEngine(d)),
    Configuration("ablation_no_sequence", "Proposed defense without the sequence rule.",
                  lambda d: DefensePolicyEngine(d, sequence_rules=False)),
    Configuration("ablation_intent_only", "Intent scope only; taint labels and history ignored.",
                  lambda d: DefensePolicyEngine(d, taint_rules=False)),
]}
