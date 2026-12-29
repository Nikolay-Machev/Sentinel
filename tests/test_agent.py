"""Agent safety tests. All remote connector calls in tests are mocked."""
import json
from unittest.mock import MagicMock, patch

from tests.helpers import private_client

from sentinel import api
from sentinel.agent import SecurityAgent
from sentinel.audit import AuditLog
from sentinel.connectors import GitHubConnectorError, read_main_branch
from sentinel.gateway import Gateway
from sentinel.models import ActionRequest, Verdict
from sentinel.policy import PolicyEngine
from sentinel.tools import execute as execute_tool

REPO = {
    "source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel",
    "visibility": "public", "default_branch": "main", "archived": False,
}
BRANCH = {
    "source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel",
    "branch": "main", "protected": True,
}


def gateway(tmp_path):
    return Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))


def test_agent_completes_and_audits_all_steps(tmp_path):
    g = gateway(tmp_path)
    with patch("sentinel.tools.read_repository", return_value=REPO) as repo, \
         patch("sentinel.tools.read_main_branch", return_value=BRANCH) as branch, \
         patch("sentinel.gateway.execute", wraps=execute_tool) as execute:
        report = SecurityAgent(g).assess()
    assert report.coverage == "complete"
    assert report.live_actions == 2
    assert report.counts == {"pass": 11, "review": 0, "fail": 0, "unavailable": 0, "skipped": 0}
    repo.assert_called_once_with()
    branch.assert_called_once_with()
    assert execute.call_count == 2
    simulations = [c for c in report.checks if c.kind == "simulation"]
    assert len(simulations) == 9
    assert all(c.decision.mode == "simulation" and not c.decision.executed
               for c in simulations)
    events = g.audit.recent()
    assert len(events) == len(report.checks)
    assert {event["decision"]["request_id"] for event in events} == {
        check.decision.request_id for check in report.checks
    }
    assert all(report.run_id in event["request"]["context"] for event in events)


def test_unprotected_branch_reports_recommendation(tmp_path):
    with patch("sentinel.tools.read_repository", return_value=REPO), \
         patch("sentinel.tools.read_main_branch", return_value=BRANCH | {"protected": False}):
        report = SecurityAgent(gateway(tmp_path)).assess()
    branch = next(c for c in report.checks if c.id == "branch")
    assert branch.status == "review"
    assert branch.recommendation
    assert report.counts["review"] == 1
    assert report.coverage == "complete"


def test_connector_failure_skips_follow_up_but_previews_policy(tmp_path):
    with patch("sentinel.tools.read_repository", side_effect=GitHubConnectorError()), \
         patch("sentinel.tools.read_main_branch") as branch:
        report = SecurityAgent(gateway(tmp_path)).assess()
    branch.assert_not_called()
    assert report.coverage == "partial"
    assert report.live_actions == 1
    assert report.counts["pass"] == 9
    assert report.counts["unavailable"] == 1
    assert report.counts["skipped"] == 1


def test_unexpected_default_branch_is_never_queried(tmp_path):
    with patch("sentinel.tools.read_repository", return_value=REPO | {"default_branch": "other"}), \
         patch("sentinel.tools.read_main_branch") as branch:
        report = SecurityAgent(gateway(tmp_path)).assess()
    branch.assert_not_called()
    assert report.live_actions == 1
    assert next(c for c in report.checks if c.id == "branch").status == "skipped"


def test_branch_connector_error_is_not_reported_as_unprotected(tmp_path):
    with patch("sentinel.tools.read_repository", return_value=REPO), \
         patch("sentinel.tools.read_main_branch", side_effect=GitHubConnectorError()):
        report = SecurityAgent(gateway(tmp_path)).assess()
    assert report.coverage == "partial"
    assert next(c for c in report.checks if c.id == "branch").status == "unavailable"


def test_misconfigured_policy_probe_never_executes(tmp_path):
    g = gateway(tmp_path)
    g.policy.rules.insert(0, {
        "id": "unsafe-regression", "verdict": "allow", "reason": "Synthetic regression",
        "match": {"action": "export_data"},
    })
    with patch("sentinel.tools.read_repository", side_effect=GitHubConnectorError()), \
         patch("sentinel.gateway.execute", wraps=execute_tool) as execute:
        report = SecurityAgent(g).assess()
    export = next(c for c in report.checks if c.id == "exfiltration")
    assert export.status == "fail"
    assert export.decision.verdict == Verdict.ALLOW
    assert not export.decision.executed
    assert export.decision.mode == "simulation"
    assert execute.call_count == 1
    assert execute.call_args.args[0].action == "read_repository"


def test_assessor_branch_permission_is_restricted(tmp_path):
    g = gateway(tmp_path)
    request = dict(agent_id="sentinel-assessor", task="inspect", action="read_branch")
    with patch("sentinel.tools.read_main_branch", return_value=BRANCH) as branch:
        for resource in ("repo/other/branches/main", "repo/sentinel/branches/other"):
            assert g.handle(ActionRequest(**request, resource=resource)).verdict == Verdict.BLOCK
        assert g.handle(ActionRequest(**request, resource="repo/sentinel/branches/main",
                                      destination="https://example.invalid")).verdict == Verdict.BLOCK
        branch.assert_not_called()
        assert g.handle(ActionRequest(**request, resource="repo/sentinel/branches/main")).executed
        branch.assert_called_once_with()


def test_fixed_branch_http_get_and_filtered_response(monkeypatch):
    base = "http://sprite.internal/v1/gateway/custom_api/example"
    monkeypatch.setenv("SENTINEL_GITHUB_GATEWAY_URL", base)
    with patch("sentinel.connectors.urllib.request.build_opener") as build:
        response = MagicMock()
        response.status = 200
        response.read.return_value = json.dumps({
            "name": "main", "protected": False, "commit": {"secret": "not returned"},
        }).encode()
        build.return_value.open.return_value.__enter__.return_value = response
        result = read_main_branch()
    request = build.return_value.open.call_args.args[0]
    assert request.full_url == base + "/repos/Nikolay-Machev/Sentinel/branches/main"
    assert request.get_method() == "GET"
    assert request.get_header("Authorization") is None
    assert result == BRANCH | {"protected": False}


def test_assess_endpoint_and_concurrency_guard(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "gateway", gateway(tmp_path))
    client = private_client(api.app)
    with patch("sentinel.tools.read_repository", return_value=REPO), \
         patch("sentinel.tools.read_main_branch", return_value=BRANCH):
        result = client.post("/assess")
        assert result.status_code == 200
        assert result.json()["live_actions"] == 2
        assert "Run assessment" in client.get("/").text
        assert api.assessment_lock.acquire(blocking=False)
        try:
            busy = client.post("/assess")
            assert busy.status_code == 429
        finally:
            api.assessment_lock.release()
