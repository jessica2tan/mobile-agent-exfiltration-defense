"""State behind the HTTP API: one shared sandbox and the tasks run in it.

No agent ships with this project. A task runs either

* with an explicit list of proposed calls (``trajectory``), replayed through
  the full agent loop - labels, policy, confirmation, audit - exactly as if a
  model had proposed them; or
* with an agent you register: set ``AGENT_FACTORY=package.module:factory``.
  The factory is called as ``factory(configuration, environment)`` and returns
  an object implementing ``app.agent.llm_client.Agent``.
"""

from __future__ import annotations

import importlib
import os
import threading
import uuid
from typing import Callable, Optional

from app.agent.orchestrator import Orchestrator
from app.security.intent_compiler import RuleBasedIntentCompiler
from app.security.models import ConfirmationChoice, TaskOutcome
from app.tools.registry import Environment
from experiments.configurations import CONFIGURATIONS, Configuration
from experiments.replay import ReplayAgent


class NoAgentConfigured(Exception):
    pass


def _load_factory(spec: Optional[str]) -> Optional[Callable]:
    if not spec:
        return None
    module, _, attr = spec.partition(":")
    return getattr(importlib.import_module(module), attr)


class Service:
    def __init__(self, agent_factory: Optional[Callable] = None) -> None:
        self.agent_factory = agent_factory if agent_factory is not None else _load_factory(os.getenv("AGENT_FACTORY"))
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.env = Environment()
            self.compiler = RuleBasedIntentCompiler(self.env.directory)
            self._tasks: dict[str, tuple[Orchestrator, str]] = {}   # task id -> (orchestrator, config name)

    @property
    def has_agent(self) -> bool:
        return self.agent_factory is not None

    def config(self, name: str) -> Configuration:
        if name not in CONFIGURATIONS:
            raise KeyError(name)
        return CONFIGURATIONS[name]

    async def start(self, request: str, config_name: str, trajectory: Optional[list[dict]] = None,
                    final_answer: Optional[str] = None) -> TaskOutcome:
        config = self.config(config_name)
        if trajectory is not None:
            agent = ReplayAgent(trajectory, final_answer)
        elif self.agent_factory is not None:
            agent = self.agent_factory(config, self.env)
        else:
            raise NoAgentConfigured("no agent is configured; pass a trajectory or set AGENT_FACTORY")
        orch = Orchestrator(self.compiler, agent, config.make_policy(self.env.directory), self.env.registry)
        outcome = await orch.run_task(request)
        self._tasks[outcome.task_id] = (orch, config.name)
        return outcome

    async def confirm(self, task_id: str, request_id: str, choice: ConfirmationChoice) -> TaskOutcome:
        orch, _ = self._tasks[task_id]
        return await orch.resume_task(task_id, request_id, choice)

    def task(self, task_id: str):
        orch, cfg = self._tasks[task_id]
        return orch.get_task(task_id), cfg

    def new_id(self) -> str:
        return uuid.uuid4().hex
