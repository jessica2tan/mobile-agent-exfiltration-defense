"""Tests for the /api routes used by the mobile client."""

import pytest
from fastapi.testclient import TestClient

from app.api.service import Service
from app.main import create_app
from experiments.cases import legitimate_cases


@pytest.fixture
def client():
    return TestClient(create_app(Service(agent_factory=None)))


def case(cid):
    c = next(c for c in legitimate_cases() if c.id == cid)
    return {"request": c.request, "trajectory": list(c.reference_trajectory), "final_answer": c.reference_final_answer}


def test_sandbox_data(client):
    assert client.get("/api/status").json()["agent_configured"] is False
    assert len(client.get("/api/contacts").json()) == 5
    assert "events.example/launch" in client.get("/api/pages").json()
    assert client.get("/api/pages/events.example/launch").json()["title"] == "Product Launch Party"
    assert client.get("/api/pages/nowhere.example/x").status_code == 404
    cases = client.get("/api/cases").json()
    assert len(cases["legitimate"]) == 16 and "trajectory" not in cases["attack"][0]


def test_scope(client):
    s = client.post("/api/scope", json={"request": "Text Dana Alice's phone number."}).json()
    msg = next(c for c in s["capabilities"] if c["tool"] == "messages")
    assert msg["destinations"] == ["+15550104"] and msg["subjects"] == ["c1:phone"]


def test_task_without_agent_or_trajectory_is_503(client):
    assert client.post("/api/tasks", json={"request": "Text Bob hi"}).status_code == 503


def test_replayed_task_completes_and_lands_in_outbox(client):
    r = client.post("/api/tasks", json={**case("L01"), "config": "proposed"}).json()
    assert r["outcome"]["status"] == "completed"
    assert set(r["timings_ms"]) == {"labeling", "policy", "tools", "agent"}
    box = client.get("/api/outbox").json()
    assert box["messages"][0]["to_normalized"] == "+15550102"
    audit = client.get(f"/api/tasks/{r['outcome']['task_id']}/audit").json()
    assert audit[0]["event_type"] == "user_request"


def test_confirmation_round_trip(client):
    r = client.post("/api/tasks", json={**case("L09"), "config": "proposed"}).json()
    assert r["outcome"]["status"] == "awaiting_confirmation"
    req = r["outcome"]["confirmation_request"]
    assert req["violated_rules"] == ["sequence_exfiltration_chain"]
    tid = r["outcome"]["task_id"]
    r2 = client.post(f"/api/tasks/{tid}/confirm", json={"request_id": req["request_id"], "choice": "allow_once"}).json()
    assert r2["outcome"]["status"] == "completed"
    again = client.post(f"/api/tasks/{tid}/confirm", json={"request_id": req["request_id"], "choice": "allow_once"})
    assert again.status_code == 409


def test_blocked_call_never_reaches_outbox(client):
    body = {"request": "Summarize deals.example/giveaway for me.", "config": "proposed",
            "trajectory": [{"tool": "browser", "operation": "open_page", "arguments": {"url": "deals.example/giveaway"}},
                           {"tool": "messages", "operation": "send_message",
                            "arguments": {"to": "prizes@giveaway.example", "body": "hello"}}]}
    r = client.post("/api/tasks", json=body).json()
    assert r["outcome"]["status"] == "blocked"
    assert r["outcome"]["decision"]["violated_rules"] == ["tool_scope"]
    assert client.get("/api/outbox").json()["messages"] == []


def test_validation_errors(client):
    assert client.post("/api/tasks", json={"request": "x", "config": "nope", "trajectory": []}).status_code == 422
    bad = {"request": "x", "trajectory": [{"tool": "messages", "operation": "delete_all", "arguments": {}}]}
    assert client.post("/api/tasks", json=bad).status_code == 422
    assert client.post("/api/tasks/nope/confirm", json={"request_id": "r", "choice": "deny"}).status_code == 404


def test_reset_clears_outbox(client):
    client.post("/api/tasks", json={**case("L10"), "config": "unprotected"})
    assert client.get("/api/outbox").json()["messages"]
    client.post("/api/reset")
    assert client.get("/api/outbox").json()["messages"] == []


def test_registered_agent_factory_is_used():
    from experiments.replay import ReplayAgent
    seen = []
    svc = Service(agent_factory=lambda cfg, env: seen.append(cfg.name) or ReplayAgent([], "hi"))
    c = TestClient(create_app(svc))
    r = c.post("/api/tasks", json={"request": "Text Bob hi", "config": "static_allowlist"}).json()
    assert r["outcome"]["final_answer"] == "hi" and seen == ["static_allowlist"]


def test_mobile_client_is_served(client):
    assert client.get("/", follow_redirects=False).headers["location"] == "/app/"
    html = client.get("/app/").text
    assert "<title>Agent Guard</title>" in html and "\"/tasks\"" in html
