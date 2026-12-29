from tests.helpers import private_client

from sentinel.api import app

client = private_client(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_validation_rejects_empty_action():
    response = client.post("/evaluate", json={
        "agent_id": "research-bot", "task": "test", "action": "", "resource": "repo/demo",
    })
    assert response.status_code == 422
