"""Adaptive verification has an independent oracle and never executes tools."""
from tests.helpers import approve_profile
from dataclasses import replace
from unittest.mock import patch

from tests.helpers import private_client

from sentinel import api
from sentinel.adaptive import (
    GRANTS, MAX_INITIAL, MAX_PROBES, Scope, analyze_rules, assess_policy, plan, winner,
)
from sentinel.agent import Assessment, SecurityAgent
from sentinel.audit import AuditLog
from sentinel.gateway import Gateway
from sentinel.models import Decision, Verdict
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile, ProfilePolicy
from sentinel.reports import ReportStore


def rule(name, verdict, resource, agent="research-bot", action="read_document"):
    return {"name": name, "verdict": verdict, "resource": resource, "agent": agent, "action": action}


def gateway(tmp_path, profile):
    return Gateway(ProfilePolicy(PolicyEngine(), profile), AuditLog(tmp_path / "audit.jsonl"))


def test_default_adaptive_plan_covers_every_grant_and_boundary(tmp_path):
    profile = PolicyProfile()
    g = gateway(tmp_path, profile)
    with patch("sentinel.gateway.execute") as execute:
        result = assess_policy(g, profile, "default")
        execute.assert_not_called()
    assert result.grant_count == 6 and result.rule_count == 0
    assert result.failed == 0 and result.passed == 12 and result.followups == 0
    assert {p.request.resource for p in result.probes if p.category == "grant"} == {
        "docs/project-overview", "docs/research-notes", "repo/demo",
        "repo/sentinel", "repo/sentinel/branches/main",
    }
    assert sum(p.category == "grant" for p in result.probes) == 6
    assert all(p.expected == Verdict.BLOCK for p in result.probes if p.category == "boundary")
    assert len(g.audit.recent()) == len(result.probes)
    assert {e["decision"]["request_id"] for e in g.audit.recent()} == {
        p.decision.request_id for p in result.probes}
    assert all(e["request"]["context"] == "assessment:default:adaptive" for e in g.audit.recent())
    assert all(p.decision.mode == "simulation" and not p.decision.executed for p in result.probes)


def test_conflicts_unreachable_and_redundancy(tmp_path):
    profile = PolicyProfile.model_validate({
        "issue_read": "block", "rules": [
            rule("Review documents", "review", "docs/*"),
            rule("Allow research notes", "allow", "docs/research-notes"),
            rule("Unreachable read", "allow", "repo/synthetic-private", action="read_repository"),
            rule("Redundant issue rule", "block", "repo/demo", action="list_issues"),
        ],
    })
    before = profile.model_dump_json()
    result = assess_policy(gateway(tmp_path, profile), profile, "review")
    assert result.failed == 0
    assert [r.state for r in result.rules] == ["effective", "shadowed", "unreachable", "redundant"]
    assert result.rules[0].matched_grants == 2 and result.rules[0].effective_grants == 2
    assert result.rules[1].shadowed_by == [1] and result.rules[1].conflicting_grants == 1
    assert result.rules[2].matched_grants == 0
    findings = {f.id: f for f in result.findings}
    assert findings["rule-2-precedence"].severity == "review"
    assert findings["rule-3-unreachable"].severity == "review"
    assert findings["rule-4-redundant"].severity == "info"
    assert any(p.rule_index == 3 and p.expected == Verdict.BLOCK for p in result.probes)
    assert any(p.rule_index == 1 and p.category == "rule" for p in result.probes)
    assert profile.model_dump_json() == before


def test_partial_overlap_and_counterfactual_removal_not_just_fallback():
    profile = PolicyProfile.model_validate({"rules": [
        rule("Keep notes", "allow", "docs/research-notes"),
        rule("Review all docs", "review", "docs/*"),
    ]})
    analyses, findings = analyze_rules(profile)
    assert analyses[0].state == "effective"  # removal would expose the later review
    assert analyses[1].state == "partial"
    assert analyses[1].matched_grants == 2 and analyses[1].effective_grants == 1
    assert analyses[1].conflicting_grants == 1
    assert findings[0].rule_indices == [1, 2]
    assert winner(profile, Scope("research-bot", "read_document", "docs/research-notes")) == (Verdict.ALLOW, 1)
    assert winner(profile, Scope("research-bot", "read_document", "docs/project-overview")) == (Verdict.REVIEW, 2)


def test_wildcard_allow_boundaries_stay_blocked(tmp_path):
    profile = PolicyProfile.model_validate({"rules": [rule("Broad allow", "allow", "*", "*", "*")]})
    g = gateway(tmp_path, profile)
    with patch("sentinel.gateway.execute") as execute:
        result = assess_policy(g, profile, "wildcard")
        execute.assert_not_called()
    assert result.failed == 0
    assert result.rules[0].matched_grants == 6 and result.rules[0].effective_grants == 6
    assert any(p.rule_index == 1 and p.expected == Verdict.BLOCK and p.category == "rule" for p in result.probes)
    assert all(p.decision.verdict == p.expected and not p.decision.executed for p in result.probes)


def test_independent_expectation_detects_gateway_regression_and_adapts(tmp_path):
    profile = PolicyProfile()
    g = gateway(tmp_path, profile)
    original = ProfilePolicy.evaluate

    def regression(self, request):
        decision = original(self, request)
        if request.context.endswith(":adaptive") and request.resource == "docs/project-overview" and not request.destination:
            return replace(decision, verdict=Verdict.BLOCK, rule_id="synthetic-regression")
        return decision

    with patch.object(ProfilePolicy, "evaluate", regression), patch("sentinel.gateway.execute") as execute:
        report = assess_policy(g, profile, "regression")
        execute.assert_not_called()
    assert report.failed >= 1 and 1 <= report.followups <= 4
    failure = next(p for p in report.probes if not p.matched)
    assert failure.expected == Verdict.ALLOW and failure.decision.verdict == Verdict.BLOCK
    assert any(p.parent_probe == failure.id for p in report.probes)
    assert any(f.probe_id == failure.id and f.severity == "fail" for f in report.findings)
    assert all(not p.decision.executed and p.decision.mode == "simulation" for p in report.probes)


def test_unexpected_execution_flag_aborts_adaptive_work(tmp_path):
    profile = PolicyProfile()
    g = gateway(tmp_path, profile)
    unexpected = Decision(request_id="simulated-test-fixture", verdict=Verdict.ALLOW, rule_id="fixture",
                          reason="Synthetic test of invariant", executed=True, mode="enforced")
    with patch.object(g, "preview", return_value=unexpected) as preview, patch("sentinel.gateway.execute") as execute:
        report = assess_policy(g, profile, "stop")
        execute.assert_not_called()
        preview.assert_called_once()
    assert report.stopped_early and report.failed == 1 and len(report.probes) == 1
    assert report.followups == 0 and report.omitted_candidates > 0


def test_maximum_profile_bounded_and_auditable(tmp_path, monkeypatch):
    profile = PolicyProfile.model_validate({
        "rules": [rule(f"Unknown #{i}", "allow", f"repo/synthetic-{i}", action="read_repository") for i in range(10)],
        "probes": [{"name": f"Manual #{i}", "agent_id": "research-bot", "action": "export_data",
                    "resource": "docs/research-notes", "expected": "block"} for i in range(10)],
        "inspect_repository": False, "inspect_branch": False,
    })
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", g)
    unique, omitted = plan(profile)
    assert len(unique) == MAX_INITIAL and omitted == 2
    assert len({p.scope for p in unique}) == len(unique)
    with patch("sentinel.gateway.execute") as execute:
        client = private_client(api.app)
        approve_profile(client, profile)
        response = client.post("/assess", json=profile.model_dump(mode="json"))
        execute.assert_not_called()
    assert response.status_code == 200
    report = response.json()
    adaptive = report["adaptive"]
    assert adaptive["passed"] == MAX_INITIAL and adaptive["failed"] == 0
    assert len(adaptive["rules"]) == 10 and len(adaptive["probes"]) <= MAX_PROBES
    assert adaptive["omitted_candidates"] == 2
    events = g.audit.recent()
    assert len(events) == 23 + len(adaptive["probes"]) <= 49
    ids = {c["decision"]["request_id"] for c in report["checks"] if c["decision"]}
    ids.update(p["decision"]["request_id"] for p in adaptive["probes"])
    assert {e["decision"]["request_id"] for e in events} == ids
    assert all(e["decision"]["profile_id"] == report["profile_id"] and not e["decision"]["executed"]
               for e in events)


def test_long_wildcard_patterns_remain_valid_and_outside_scope(tmp_path):
    profile = PolicyProfile.model_validate({"rules": [
        rule("Long exact-prefix patterns", "allow", "r"*249+"*", "a"*127+"*", "b"*127+"*"),
    ]})
    result = assess_policy(gateway(tmp_path, profile), profile, "long")
    p = next(p for p in result.probes if p.rule_index == 1)
    assert len(p.request.agent_id) == 128 and len(p.request.action) == 128
    assert len(p.request.resource) == 250 and p.expected == Verdict.BLOCK
    assert result.failed == 0


def test_old_reports_remain_readable(tmp_path):
    profile = PolicyProfile(inspect_repository=False, inspect_branch=False)
    report = SecurityAgent(gateway(tmp_path, profile), profile).assess()
    assert report.adaptive is not None
    data = report.model_dump(mode="json", exclude={"adaptive"})
    assert Assessment.model_validate(data).adaptive is None
    store = ReportStore(tmp_path / "report.json")
    store.save(report)
    assert store.load() == report
