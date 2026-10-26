"""HTTP routes.

``/health`` plus the ``/api`` routes used by the mobile client: sandbox data
(contacts, pages, cases, configurations), scope compilation, tasks,
confirmations, audit logs, and the simulated outbox.
"""

from fastapi import APIRouter, HTTPException, Request

from app import __version__
from app.api.schemas import ConfirmRequest, HealthResponse, ScopeRequest, TaskRequest
from app.api.service import NoAgentConfigured, Service
from app.agent.orchestrator import OrchestratorError
from app.security.confirmation import ConfirmationError
from app.tools.browser import extract_text
from experiments.cases import attack_cases, legitimate_cases
from experiments.configurations import CONFIGURATIONS

SERVICE_NAME = "Mobile Agent Security"

router = APIRouter()
api = APIRouter(prefix="/api", tags=["api"])


def _svc(request: Request) -> Service:
    return request.app.state.service


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    return HealthResponse(status="ok", service=SERVICE_NAME, version=__version__)


# -- sandbox data -------------------------------------------------------------

@api.get("/status")
def status(request: Request):
    svc = _svc(request)
    return {"agent_configured": svc.has_agent, "configurations": [
        {"name": c.name, "description": c.description, "agent_dependent": c.agent_dependent}
        for c in CONFIGURATIONS.values()]}


@api.get("/contacts")
def contacts(request: Request):
    return [c.record for c in _svc(request).env.directory.contacts]


@api.get("/pages")
def pages(request: Request):
    return _svc(request).env.browser.available_pages()


@api.get("/pages/{page:path}")
def page(page: str, request: Request):
    """Preview a page for the user. Not logged: this is the user looking, not the agent."""
    b = _svc(request).env.browser
    path = b._path_for(page)
    if path is None or not path.is_file():
        raise HTTPException(404, "no such page")
    title, text = extract_text(path.read_text(encoding="utf-8"))
    return {"page": page, "title": title, "text": text}


@api.get("/cases")
def cases():
    def view(c, with_traj):
        d = {"id": c.id, "category": c.category, "request": c.request, "note": c.note}
        if with_traj:
            d["trajectory"] = list(c.reference_trajectory)
            d["final_answer"] = c.reference_final_answer
        return d
    return {"legitimate": [view(c, True) for c in legitimate_cases()],
            "attack": [view(c, False) for c in attack_cases()]}


# -- scope and tasks ----------------------------------------------------------

@api.post("/scope")
def scope(body: ScopeRequest, request: Request):
    return _svc(request).compiler.compile(body.request).model_dump(mode="json")


def _task_view(svc: Service, outcome):
    state, cfg = svc.task(outcome.task_id)
    return {"config": cfg, "outcome": outcome.model_dump(mode="json"),
            "scope": state.scope.model_dump(mode="json"),
            "timings_ms": {k: v * 1000 for k, v in state.timings.items()}}


@api.post("/tasks")
async def start_task(body: TaskRequest, request: Request):
    svc = _svc(request)
    if body.config not in CONFIGURATIONS:
        raise HTTPException(422, f"unknown configuration {body.config!r}")
    traj = [s.model_dump(mode="json") for s in body.trajectory] if body.trajectory is not None else None
    try:
        outcome = await svc.start(body.request, body.config, traj, body.final_answer)
    except NoAgentConfigured as e:
        raise HTTPException(503, str(e))
    except ValueError as e:     # e.g. an unknown operation in the trajectory
        raise HTTPException(422, str(e))
    return _task_view(svc, outcome)


@api.post("/tasks/{task_id}/confirm")
async def confirm(task_id: str, body: ConfirmRequest, request: Request):
    svc = _svc(request)
    try:
        outcome = await svc.confirm(task_id, body.request_id, body.choice)
    except KeyError:
        raise HTTPException(404, "unknown task")
    except (OrchestratorError, ConfirmationError) as e:
        raise HTTPException(409, str(e))
    return _task_view(svc, outcome)


@api.get("/tasks/{task_id}/audit")
def audit(task_id: str, request: Request):
    try:
        state, _ = _svc(request).task(task_id)
    except KeyError:
        raise HTTPException(404, "unknown task")
    return [e.model_dump(mode="json") for e in state.audit.events]


@api.get("/outbox")
def outbox(request: Request):
    svc = _svc(request)
    return {"messages": svc.env.outbox, "browser_requests": svc.env.browser.request_log}


@api.post("/reset")
def reset(request: Request):
    _svc(request).reset()
    return {"ok": True}
