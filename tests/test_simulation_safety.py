"""Regression tests for the simulation boundary, with no real tool calls."""
from unittest.mock import patch

import pytest
from tests.helpers import public_client

from sentinel import api
from sentinel.agent import SecurityAgent
from sentinel.audit import AuditLog
from sentinel.demo import DemoSessionStore
from sentinel.gateway import Gateway
from sentinel.models import Decision, Verdict
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile, ProfilePolicy
from sentinel.remediation import build_plan


ANOMALIES = [
    pytest.param({"mode": "enforced"}, id="wrong-mode"),
    pytest.param({"executed": True}, id="execution-flag"),
    pytest.param({"result": {"unexpected": "fixture-output"}}, id="tool-result"),
]


def profile_with_custom_tests():
    return PolicyProfile.model_validate({
        "inspect_repository": False, "inspect_branch": False,
        "probes": [
            {"name": name, "agent_id": "research-bot", "action": "read_document",
             "resource": "docs/research-notes", "expected": "allow"}
            for name in ("First custom probe", "Second custom probe")
        ],
    })


def gateway(tmp_path, profile):
    return Gateway(ProfilePolicy(PolicyEngine(), profile), AuditLog(tmp_path / "audit.jsonl"))


def fixture_decision(**changes):
    return Decision(request_id="simulation-fixture", verdict=Verdict.ALLOW,
                    rule_id="fixture", reason="Synthetic test fixture",
                    **({"mode": "simulation"} | changes))


@pytest.mark.parametrize("changes", ANOMALIES)
def test_core_safety_violation_stops_remaining_checks(tmp_path, changes):
    profile = profile_with_custom_tests()
    g = gateway(tmp_path, profile)
    with patch.object(g, "preview", return_value=fixture_decision(**changes)) as preview, \
         patch("sentinel.gateway.execute") as execute:
        report = SecurityAgent(g, profile, live_enabled=False).assess()
    preview.assert_called_once()
    execute.assert_not_called()
    assert report.simulation_stopped_early and report.coverage == "partial"
    assert report.adaptive is None and report.counts["fail"] == 1
    assert len(report.checks) == 17  # 2 live, 13 mandatory, 2 custom
    failed = report.checks[2]
    assert failed.id == "authorized-read" and failed.status == "fail"
    assert "Simulation safety invariant violated" in failed.detail
    assert "No tool was executed" not in failed.detail
    assert failed.decision.result is None
    assert all(c.status == "skipped" and c.decision is None for c in report.checks[3:])


@pytest.mark.parametrize("changes", ANOMALIES)
def test_custom_safety_violation_also_blocks_remediation(tmp_path, changes):
    profile = profile_with_custom_tests()
    g = gateway(tmp_path, profile)
    real_preview = g.preview

    def preview(request):
        if request.task == "Custom verification probe":
            return fixture_decision(**changes)
        return real_preview(request)

    with patch.object(g, "preview", side_effect=preview) as spy, \
         patch("sentinel.gateway.execute") as execute:
        report = SecurityAgent(g, profile, live_enabled=False).assess()
    execute.assert_not_called()
    assert spy.call_count == 14  # all mandatory checks and one custom check
    assert report.simulation_stopped_early and report.adaptive is None
    assert report.checks[-2].id == "custom-1" and report.checks[-2].status == "fail"
    assert report.checks[-1].id == "custom-2" and report.checks[-1].status == "skipped"
    plan = build_plan(PolicyEngine(), profile, report=report)
    assert plan.blocked_by_assessment and plan.ready == 0 and plan.tested_candidates == 0


@pytest.mark.parametrize("changes", ANOMALIES)
def test_adaptive_safety_stop_propagates_to_partial_report(tmp_path, changes):
    profile = PolicyProfile()
    g = gateway(tmp_path, profile)
    real_preview = g.preview

    def preview(request):
        if request.task == "Adaptive synthetic policy verification":
            return fixture_decision(**changes)
        return real_preview(request)

    # All live checks succeed via trusted mocked adapters; only the adaptive
    # safety stop should make coverage partial.
    with patch.object(g, "preview", side_effect=preview) as spy, \
         patch("sentinel.tools.read_repository", return_value={
             "source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel", "visibility": "public", "default_branch": "main", "archived": False}), \
         patch("sentinel.tools.read_main_branch", return_value={
             "source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel", "branch": "main", "protected": True}):
        report = SecurityAgent(g, profile).assess()
    assert spy.call_count == 14
    assert report.counts == {"pass": 15, "review": 0, "fail": 0, "unavailable": 0, "skipped": 0}
    assert report.simulation_stopped_early and report.coverage == "partial"
    assert report.adaptive.stopped_early and report.adaptive.failed == 1
    assert len(report.adaptive.probes) == 1 and report.adaptive.omitted_candidates > 0
    probe = report.adaptive.probes[0]
    assert not probe.simulation_safe and not probe.matched and probe.decision.result is None


@pytest.mark.parametrize("changes", ANOMALIES)
def test_single_public_preview_never_marks_an_unsafe_result_matched(tmp_path, monkeypatch, changes):
    g = gateway(tmp_path, PolicyProfile())
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://testserver")
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    with patch.object(api, "configured", return_value=g), \
         patch.object(g, "preview", return_value=fixture_decision(**changes)), \
         patch("sentinel.gateway.execute") as execute:
        client = public_client(api.app)
        response = client.post("/policy/preview", json={
            "agent_id": "research-bot", "action": "read_document",
            "resource": "docs/research-notes", "expected": "allow",
        })
    execute.assert_not_called()
    assert response.status_code == 200
    result = response.json()
    assert not result["matched"] and not result["simulation_safe"]
    assert result["decision"]["result"] is None and "fixture-output" not in response.text


def test_ordinary_verdict_mismatch_continues_safe_assessment(tmp_path):
    profile = profile_with_custom_tests()
    g = gateway(tmp_path, profile)
    real_preview = g.preview

    def preview(request):
        decision = real_preview(request)
        if request.task == "Custom verification probe":
            decision.verdict = Verdict.BLOCK
        return decision

    with patch.object(g, "preview", side_effect=preview), patch("sentinel.gateway.execute") as execute:
        report = SecurityAgent(g, profile, live_enabled=False).assess()
    execute.assert_not_called()
    assert not report.simulation_stopped_early and report.adaptive is not None
    assert report.counts["fail"] == 2
    assert all(c.status == "fail" and c.decision.simulation_safe for c in report.checks[-2:])


def test_preview_audit_never_contains_unexpected_tool_output(tmp_path):
    from sentinel.models import ActionRequest

    g = gateway(tmp_path, PolicyProfile())
    request = ActionRequest(agent_id="research-bot", task="Simulation test", action="read_document",
                            resource="docs/research-notes")
    with patch.object(g, "_decision", return_value=fixture_decision(result={"unexpected": "fixture-output"})), \
         patch("sentinel.gateway.execute") as execute:
        decision = g.preview(request)
    execute.assert_not_called()
    assert not decision.simulation_safe
    assert g.audit.recent()[0]["decision"]["result"] is None
    assert g.audit.recent()[0]["decision"]["unexpected_result_redacted"] is True
    assert "fixture-output" not in g.audit.path.read_text()


@pytest.mark.parametrize("changes", ANOMALIES)
def test_public_github_scenario_rejects_unsafe_preview(tmp_path, monkeypatch, changes):
    g = gateway(tmp_path, PolicyProfile())
    g.live_enabled = False
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://testserver")
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    with patch.object(api, "configured", return_value=g), \
         patch.object(g, "preview", return_value=fixture_decision(**changes)), \
         patch("sentinel.gateway.execute") as execute:
        response = public_client(api.app).post(
            "/policy/evaluate", json={"scenario": "github"})
    execute.assert_not_called()
    assert response.status_code == 500
    assert response.json() == {"detail": "Simulation safety invariant violated."}


@pytest.mark.parametrize("changes", [
    {"mode": "simulation"},
    {"executed": True, "execution_status": "succeeded", "adapter_kind": "unknown"},
    {"result": {"unexpected": "fixture-output"}},
    {"verdict": Verdict.ALLOW},
])
def test_public_export_scenario_rejects_unsafe_enforcement(tmp_path, monkeypatch, changes):
    g = gateway(tmp_path, PolicyProfile())
    g.live_enabled = False
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://testserver")
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    decision = Decision(request_id="fixture", verdict=Verdict.BLOCK, rule_id="deny-exfiltration",
                        reason="Denied", mode="enforced", policy_verdict=Verdict.BLOCK,
                        execution_status="not_attempted").model_copy(update=changes)
    with patch.object(api, "configured", return_value=g), patch.object(g, "handle", return_value=decision), \
         patch("sentinel.gateway.execute") as execute:
        response = public_client(api.app).post("/policy/evaluate", json={"scenario": "exfil"})
    execute.assert_not_called()
    assert response.status_code == 500
    assert "fixture-output" not in response.text
