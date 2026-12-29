"""Policy impact comparison is finite, counterfactual, and side-effect free."""
from dataclasses import replace
from unittest.mock import patch

from fastapi.testclient import TestClient
from tests.helpers import private_client

from sentinel import api
from sentinel.audit import AuditLog
from sentinel.demo import DemoSessionStore
from sentinel.gateway import Gateway
from sentinel.impact import MAX_SCOPES, compare_profiles
from sentinel.models import ActionRequest, Verdict
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile, ProfilePolicy


def rule(name, verdict, resource, agent="research-bot", action="read_document"):
    return {"name": name, "verdict": verdict, "resource": resource, "agent": agent, "action": action}


def test_effective_restrictions_consider_each_resource_and_rule():
    old = PolicyProfile()
    new = PolicyProfile.model_validate({"name": "Strict but scoped", "document_read": "review",
                                        "github_read": "block", "rules": [
                                            rule("Explicit notes access", "allow", "docs/research-notes"),
                                        ]})
    result = compare_profiles(PolicyEngine(), old, new)
    assert result.current_id == old.identifier() and result.proposed_id == new.identifier()
    assert result.summary.trusted_grants == 6
    assert result.summary.restricted == 2 and result.summary.relaxed == 0
    assert result.summary.unchanged == 4 and result.summary.no_longer_allowed == 2
    assert result.summary.newly_allowed == 0
    docs = {r.scope.resource: r for r in result.grants if r.scope.action == "read_document"}
    assert docs["docs/project-overview"].proposed.verdict == Verdict.REVIEW
    assert docs["docs/research-notes"].proposed.verdict == Verdict.ALLOW
    assert docs["docs/research-notes"].change == "unchanged" and docs["docs/research-notes"].rule_changed
    assert result.proposed_consistent and result.summary.proposed_boundaries_blocked == result.summary.boundary_cases
    assert all(r.proposed.verdict == Verdict.BLOCK for r in result.boundaries)
    assert result.mode == "simulation" and not result.executed and not result.audit_written


def test_reorder_can_relax_existing_grant_but_not_expand_ceiling():
    old = PolicyProfile.model_validate({"rules": [
        rule("Review docs", "review", "docs/*"), rule("Allow notes", "allow", "docs/research-notes")
    ]})
    new = old.model_copy(update={"rules": tuple(reversed(old.rules))})
    result = compare_profiles(PolicyEngine(), old, new)
    assert result.summary.relaxed == 1 and result.summary.newly_allowed == 1
    notes = next(r for r in result.grants if r.scope.resource == "docs/research-notes")
    assert notes.current.verdict == Verdict.REVIEW and notes.proposed.verdict == Verdict.ALLOW
    assert notes.current.rule_id == notes.proposed.rule_id == "profile-rule-1"
    assert notes.rule_changed  # same index, different winning rule/reason
    assert any(f.id.endswith("-precedence") for f in result.current_findings)
    assert result.proposed_consistent
    assert all(r.proposed.verdict == Verdict.BLOCK for r in result.boundaries)


def manual(name, expected, resource="docs/research-notes", action="read_document", **fields):
    return dict(name=name, agent_id="research-bot", action=action, resource=resource, expected=expected) | fields


def test_custom_expectation_regressions_changes_removals_and_duplicates():
    old = PolicyProfile.model_validate({"probes": [
        manual("Retained", "allow"), manual("Changed", "allow"), manual("Removed", "allow"),
        manual("Duplicate", "allow"), manual("Duplicate", "block"),
    ]})
    new = PolicyProfile.model_validate({"document_read": "block", "probes": [
        manual("Retained", "allow"), manual("Changed", "block"),
        manual("Duplicate", "allow"), manual("Duplicate", "block"),
        manual("New", "block", "repo/synthetic-unapproved", "read_repository"),
    ]})
    result = compare_profiles(PolicyEngine(), old, new)
    tests = result.custom_tests
    assert [t.status for t in tests] == ["regression", "unchanged", "removed", "regression", "improvement", "added"]
    changed = tests[1]
    assert changed.expectation_changed and changed.proposed_passed and not changed.previous_expectation_met
    assert tests[2].proposed_index is None and tests[2].previous_expectation_met is False
    assert tests[3].proposed_index == 3 and tests[4].proposed_index == 4
    assert result.summary.manual_regressions == 2 and result.summary.manual_improvements == 1
    assert result.summary.manual_added == 1 and result.summary.manual_removed == 1
    assert result.summary.previous_expectations_broken == 4
    assert result.proposed_consistent  # an intentional user expectation failure is not a ceiling violation
    assert any(r.scope.resource == "repo/synthetic-unapproved" and r.category == "manual" for r in result.boundaries)


def test_changed_proposal_is_added_and_removed_not_mispaired():
    old = PolicyProfile.model_validate({"probes": [manual("Same name", "allow")]})
    new = PolicyProfile.model_validate({"probes": [manual("Same name", "allow", "docs/project-overview")]})
    result = compare_profiles(PolicyEngine(), old, new)
    assert [t.status for t in result.custom_tests] == ["removed", "added"]


def test_live_configuration_diff_is_symbolic_and_no_adapter_called():
    old = PolicyProfile()
    new = PolicyProfile(inspect_repository=False, inspect_branch=False, archived_repository="fail")
    with patch("sentinel.gateway.execute") as execute, patch("sentinel.tools.read_repository") as repo:
        result = compare_profiles(PolicyEngine(), old, new)
        execute.assert_not_called()
        repo.assert_not_called()
    changes = {r.field: r for r in result.verification_changes}
    assert set(changes) == {"inspect_repository", "inspect_branch", "archived_repository"}
    assert changes["inspect_repository"].current is True and changes["inspect_repository"].proposed is False
    assert changes["archived_repository"].current == "review" and changes["archived_repository"].proposed == "fail"
    assert result.summary.unchanged == 6


def test_independent_oracle_flags_draft_misbehavior_even_if_policy_evaluator_regresses():
    baseline = PolicyEngine()
    old, new = PolicyProfile(), PolicyProfile(name="Regressed")
    original = ProfilePolicy.evaluate

    def regression(self, request):
        d = original(self, request)
        if request.context == "impact:simulation" and self.profile.name == "Regressed" and request.action == "export_data":
            return replace(d, verdict=Verdict.ALLOW, rule_id="synthetic-regression")
        return d

    with patch.object(ProfilePolicy, "evaluate", regression), patch("sentinel.gateway.execute") as execute:
        result = compare_profiles(baseline, old, new)
        execute.assert_not_called()
    assert not result.proposed_consistent
    assert result.summary.proposed_mismatches == 1 and result.summary.current_mismatches == 0
    assert result.summary.proposed_boundaries_blocked == result.summary.boundary_cases - 1
    row = next(r for r in result.boundaries if r.scope.action == "export_data")
    assert row.proposed.expected == Verdict.BLOCK and row.proposed.verdict == Verdict.ALLOW


def test_worst_case_comparison_bounded_unique_and_not_reexecuted():
    def make(prefix):
        return PolicyProfile.model_validate({"name": prefix, "rules": [
            rule(f"{prefix} unknown {i}", "allow", f"repo/{prefix}-{i}", action="read_repository") for i in range(10)
        ], "probes": [
            manual(f"{prefix} test {i}", "block", f"docs/{prefix}-{i}") for i in range(10)
        ]})
    current, proposed = make("current"), make("draft")
    called = []
    original = ProfilePolicy.evaluate

    def track(self, request):
        called.append((self.profile.name, request.agent_id, request.action, request.resource, request.destination))
        return original(self, request)

    with patch.object(ProfilePolicy, "evaluate", track), patch("sentinel.gateway.execute") as execute:
        result = compare_profiles(PolicyEngine(), current, proposed)
        execute.assert_not_called()
    assert result.evaluated_scopes <= MAX_SCOPES
    assert len(called) == len(set(called)) == 2 * result.evaluated_scopes
    assert len(result.custom_tests) == 20
    assert result.current_plan_omitted == result.proposed_plan_omitted == 2
    assert result.proposed_consistent


def test_private_api_does_not_read_write_or_change_shared_state(tmp_path, monkeypatch):
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", g)
    g.handle(ActionRequest(agent_id="research-bot", action="read_document", resource="docs/research-notes", task="Private marker"))
    (tmp_path / "latest-assessment.json").write_text("PRIVATE DATA NOT FOR COMPARISON")
    old_audit = g.audit.path.read_bytes()
    old_rules = repr(g.policy.rules)
    with patch.object(g.audit,"recent",side_effect=AssertionError("Do not read audit")), \
         patch.object(g.audit,"write",side_effect=AssertionError("Do not write audit")), \
         patch.object(api,"report_store",side_effect=AssertionError("Do not read report")), \
         patch("sentinel.gateway.execute") as execute:
        response = private_client(api.app).post("/policy/impact", json={"current": {}, "proposed": {"document_read":"review"}})
        execute.assert_not_called()
    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["restricted"] == 2 and data["proposed_consistent"]
    assert "PRIVATE" not in response.text
    assert g.audit.path.read_bytes() == old_audit
    assert (tmp_path / "latest-assessment.json").read_text() == "PRIVATE DATA NOT FOR COMPARISON"
    assert repr(g.policy.rules) == old_rules


def test_public_impact_only_uses_submitted_profiles_and_is_guarded(tmp_path, monkeypatch):
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    g.handle(ActionRequest(agent_id="research-bot", action="read_document", resource="docs/research-notes", task="PRIVATE_MARKER"))
    before = g.audit.path.read_bytes()
    monkeypatch.setattr(api, "gateway", g)
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://testserver")
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    a = TestClient(api.app, base_url="https://testserver")
    b = TestClient(api.app, base_url="https://testserver")
    for browser in (a, b):
        assert browser.get("/").status_code == 200
    a.post("/policy/evaluate",json={"scenario":"safe"})
    prior_events = a.get("/events").json()
    body = {"current":{"name":"A-only","document_read":"block"},"proposed":{"document_read":"allow"}}
    reply = a.post("/policy/impact",json=body,headers={"Origin":"https://testserver"})
    assert reply.status_code == 200
    data = reply.json()
    assert data["current_profile"]["name"] == "A-only"
    assert data["summary"]["newly_allowed"] == 2
    assert data["mode"] == "simulation" and data["audit_written"] is False and data["executed"] is False
    assert "PRIVATE_MARKER" not in reply.text
    assert a.get("/events").json() == prior_events and b.get("/events").json() == []
    assert a.get("/assessment/latest").json() is None and b.get("/assessment/latest").json() is None
    assert b.post("/policy/impact",json={"current":{},"proposed":{}}).json()["current_profile"]["name"] == "Balanced"
    assert a.post("/policy/impact",json=body,headers={"Origin":"https://other.invalid"}).status_code == 403
    assert g.audit.path.read_bytes() == before


def test_impact_validates_both_profiles_and_rejects_execution_parameters():
    client = private_client(api.app)
    for body in (
        {"current":{}, "proposed":{"github_read":"execute"}},
        {"current":{"ignore_ceiling":True}, "proposed":{}},
        {"current":{}, "proposed":{}, "execute":True},
        {"current":{}, "proposed":{"inspect_branch":True,"inspect_repository":False}},
        {"proposed":{}},
    ):
        assert client.post("/policy/impact",json=body).status_code == 422


def test_impact_preview_controls_served():
    page = private_client(api.app).get("/").text
    assert 'id="impact-preview"' in page and 'id="impact-results"' in page
    assert 'id="profile-save" disabled' in page
