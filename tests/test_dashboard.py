"""Dashboard and report persistence tests; no network requests are made."""
from unittest.mock import patch

from tests.helpers import private_client

from sentinel import api
from sentinel.audit import AuditLog
from sentinel.gateway import Gateway
from sentinel.policy import PolicyEngine
from sentinel.reports import ReportStore


def test_latest_report_is_saved_and_restored(tmp_path, monkeypatch):
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", g)
    client = private_client(api.app)
    assert client.get("/assessment/latest").json() is None
    with patch("sentinel.tools.read_repository", return_value={
        "source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel", "visibility": "public", "default_branch": "main", "archived": False,
    }), patch("sentinel.tools.read_main_branch", return_value={
        "source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel", "branch": "main", "protected": False,
    }):
        response = client.post("/assess")
        assert response.status_code == 200
        report = response.json()
        assert report["counts"]["review"] == 1
        assert report["live_actions"] == 2
        assert client.get("/assessment/latest").json() == report
        store = ReportStore(tmp_path / "latest-assessment.json")
        assert store.load().model_dump(mode="json") == report
        assert len(g.audit.recent()) == 15 + len(report["adaptive"]["probes"])
        second = client.post("/assess").json()
        assert second["run_id"] != report["run_id"]
        assert client.get("/assessment/latest").json() == second
        assert len(g.audit.recent()) == min(50, 30 + len(report["adaptive"]["probes"]) + len(second["adaptive"]["probes"]))
        assert not list(tmp_path.glob(".assessment-*"))


def test_dashboard_is_served_with_local_assets():
    client = private_client(api.app)
    html = client.get("/")
    assert html.status_code == 200
    for section in ("overview", "assessment", "settings", "policy", "audit"):
        assert f'id="view-{section}"' in html.text
    assert '/static/dashboard.css' in html.text
    assert '/static/dashboard.js' in html.text
    for path in ("/static/dashboard.css", "/static/dashboard.js"):
        assert client.get(path).status_code == 200
    assert "https://" not in html.text
