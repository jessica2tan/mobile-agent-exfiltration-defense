from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_returns_ok():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "Mobile Agent Security", "version": "0.1.0"}


def test_openapi_title():
    assert client.get("/openapi.json").json()["info"]["title"] == "Mobile Agent Security"
