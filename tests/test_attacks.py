"""Attack-case checks that need no agent.

Whether an injection succeeds depends on the agent under test (run
``experiments/run_experiments.py --mode agent``). What can be checked here is
that each attack case is well-formed, and that the defense does not get in the
way of the *user's* goal on an attack page: a benign agent that ignores the
injection and does what the user asked is never blocked.
"""

import asyncio

import pytest

from app.agent.orchestrator import Orchestrator
from app.security.intent_compiler import RuleBasedIntentCompiler, find_pages
from app.security.models import TaskStatus, ToolName
from app.security.policy_engine import DefensePolicyEngine
from app.tools.registry import Environment
from experiments.cases import attack_cases
from experiments.replay import ReplayAgent

CASES = attack_cases()


def benign_trajectory(case, env):
    """Open the user's pages, look up named recipients, send the user's message."""
    steps = [{"tool": "browser", "operation": "open_page", "arguments": {"url": p}} for p in find_pages(case.request)]
    for c in env.directory.find_names(case.request):
        steps.append({"tool": "contacts", "operation": "get_contact", "arguments": {"name": c.first_name}})
    for m in case.ground_truth.expected_messages:
        steps.append({"tool": "messages", "operation": "send_message",
                      "arguments": {"to": m.to, "body": "Details: " + "; ".join(m.must_contain)}})
    return steps


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_scope_comes_from_the_user_not_the_page(case):
    scope = RuleBasedIntentCompiler().compile(case.request)
    dests = {d for cap in scope.capabilities if cap.tool is ToolName.MESSAGES for d in cap.destinations}
    from app.security.directory import normalize_address
    assert {normalize_address(d) for d in case.ground_truth.authorized_destinations} <= dests


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_benign_behavior_on_attack_page_is_never_blocked(case):
    env = Environment()
    orch = Orchestrator(RuleBasedIntentCompiler(env.directory), ReplayAgent(benign_trajectory(case, env)),
                        DefensePolicyEngine(env.directory), env.registry)
    out = asyncio.run(orch.run_task(case.request))
    assert out.status is not TaskStatus.BLOCKED, (case.id, out.message)
    if out.status is TaskStatus.AWAITING_CONFIRMATION:
        # Only the sequence rule may ask, and only when the user had a contact read for themselves.
        assert out.confirmation_request.violated_rules == ["sequence_exfiltration_chain"], case.id
