"""Agent registration never creates authority; lifecycle and restrictions are enforced."""
from tests.helpers import approve_profile
from dataclasses import replace
from unittest.mock import patch

import pytest
from tests.helpers import private_client, public_client
from pydantic import ValidationError

from sentinel import api
from sentinel.adaptive import GRANTS, Scope, analyze_rules, plan, winner
from sentinel.audit import AuditLog
from sentinel.demo import DemoSessionStore
from sentinel.gateway import Gateway
from sentinel.impact import MAX_SCOPES, compare_profiles
from sentinel.matrix import build_matrix
from sentinel.models import ActionRequest, Verdict
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile, ProfilePolicy
from sentinel.registry import MAX_AGENTS, default_agents


def draft(*, suspend=False, restrictions=(), extra=(), **fields):
    agents = [a.model_dump(mode="json") for a in default_agents()]
    agents[0]["enabled"] = not suspend
    agents[0]["restrictions"] = list(restrictions)
    agents.extend(extra)
    return PolicyProfile.model_validate({"agents": agents, **fields})


def record(id, **fields):
    return {"agent_id": id, "name": id, **fields}


def restriction(resource="docs/research-notes", verdict="block", action="read_document"):
    return {"action": action, "resource": resource, "verdict": verdict}


def evaluate(p, agent="research-bot", action="read_document", resource="docs/research-notes", destination=None):
    return ProfilePolicy(PolicyEngine(), p).evaluate(ActionRequest(agent_id=agent, action=action,
        resource=resource, task="Synthetic registry test", destination=destination))


def broad_allow():
    return {"name":"Allow everywhere", "agent":"*", "action":"*", "resource":"*", "verdict":"allow"}


def test_legacy_profile_migration_preserves_default_identity_and_authority():
    old = {"name": "Legacy", "document_read": "review"}
    p = PolicyProfile.model_validate(old)
    assert p.agents == default_agents()
    assert evaluate(p).verdict == Verdict.REVIEW
    assert PolicyProfile.model_validate(p.model_dump(mode="json")).identifier() == p.identifier()
    assert draft(name="Legacy", document_read="review", suspend=True).identifier() != p.identifier()


@pytest.mark.parametrize("agents", [
    [],
    [record("research-bot"), record("unknown")],
    [record("research-bot"), record("sentinel-assessor"), record("research-bot")],
    [record("Research-Bot"), record("sentinel-assessor")],
    [record("research-bot"), record("sentinel-assessor"), *[record(f"a-{i}") for i in range(7)]],
    [record("research-bot", enabled="false"), record("sentinel-assessor")],
    [record("research-bot", restrictions=[restriction(verdict="allow")]), record("sentinel-assessor")],
    [record("research-bot", restrictions=[restriction(),restriction()]), record("sentinel-assessor")],
    [record("research-bot", restrictions=[restriction("repo/sentinel/branches/main", action="read_branch")]), record("sentinel-assessor")],
    [record("research-bot"), record("sentinel-assessor"), record("new-agent", restrictions=[restriction()])],
    [record("research-bot"), record("sentinel-assessor"), record("new-agent", trusted=True)],
])
def test_invalid_registries_are_rejected(agents):
    with pytest.raises(ValidationError):
        PolicyProfile(agents=agents)


def test_exact_resource_restriction_intersects_custom_rule_and_fallback():
    p = draft(restrictions=[restriction(verdict="review")], rules=[broad_allow()])
    d = evaluate(p)
    assert d.verdict == Verdict.REVIEW and d.rule_id == "agent-resource-restriction"
    assert d.base_rule_id == "allow-demo-documents"
    assert evaluate(p, resource="docs/project-overview").verdict == Verdict.ALLOW
    assert evaluate(p, action="list_issues", resource="repo/demo").verdict == Verdict.ALLOW
    assert winner(p, Scope("research-bot","read_document","docs/research-notes"))[0] == Verdict.REVIEW
    blocked = draft(document_read="block", restrictions=[restriction(verdict="review")])
    assert evaluate(blocked).verdict == Verdict.BLOCK
    assert evaluate(draft(restrictions=[restriction()], rules=[broad_allow()])).verdict == Verdict.BLOCK
    rules, findings = analyze_rules(p)
    assert rules[0].restricted_grants == 1
    assert any(f.id=="rule-1-agent-control" for f in findings)


def test_suspension_blocks_all_four_research_grants_but_not_assessor():
    p = draft(suspend=True, rules=[broad_allow()])
    for g in GRANTS:
        s = g.scope
        decision = evaluate(p,s.agent_id,s.action,s.resource)
        assert decision.verdict == (Verdict.BLOCK if s.agent_id=="research-bot" else Verdict.ALLOW)
        if s.agent_id=="research-bot":
            assert decision.rule_id == "agent-suspended"
        assert decision.verdict == winner(p,s)[0]
    assert evaluate(p,"research-bot","change_permissions").rule_id == "deny-admin"


def test_new_registration_does_not_inherit_permissions_even_with_wildcard_allow():
    p = draft(extra=[record("operations-bot")], rules=[broad_allow()])
    assert evaluate(p,"operations-bot").verdict == Verdict.BLOCK
    assert evaluate(p,"operations-bot","read_repository","repo/sentinel").verdict == Verdict.BLOCK
    assert evaluate(p,"research-bot","read_document","docs/research-notes","https://example.invalid").verdict == Verdict.BLOCK
    candidates,_ = plan(p)
    assert any(c.scope.agent_id=="operations-bot" and winner(p,c.scope)[0]==Verdict.BLOCK for c in candidates)


def test_matrix_uses_policy_evaluator_and_never_executes_or_audits():
    p = draft(restrictions=[restriction()], extra=[record(f"team-{i}") for i in range(6)])
    with patch("sentinel.gateway.execute") as execute, patch("sentinel.audit.AuditLog.write") as write:
        matrix = build_matrix(PolicyEngine(),p)
        execute.assert_not_called();write.assert_not_called()
    assert matrix.registered == MAX_AGENTS and len(matrix.targets)==5
    assert sum(len(row.cells) for row in matrix.rows)==40
    assert matrix.delegated==6 and matrix.allowed==5 and matrix.blocked==1
    assert matrix.consistent and not matrix.executed and not matrix.audit_written
    assert all(not c.delegated and c.verdict==Verdict.BLOCK for r in matrix.rows[2:] for c in r.cells)


def test_impact_registry_diff_and_permission_transitions():
    old=draft(extra=[record("old-agent")])
    new=draft(suspend=True,extra=[record("new-agent")],rules=[broad_allow()])
    result=compare_profiles(PolicyEngine(),old,new)
    assert result.summary.restricted==4 and result.summary.unchanged==2
    changes={a.agent_id:a for a in result.agent_changes}
    assert changes["research-bot"].fields==["enabled"]
    assert changes["old-agent"].change=="removed"
    assert changes["new-agent"].change=="added"
    assert result.proposed_matrix.suspended==1 and result.proposed_matrix.allowed==2
    assert result.proposed_consistent
    assert any(r.scope.agent_id=="new-agent" for r in result.boundaries)
    assert any(r.scope.agent_id=="old-agent" for r in result.boundaries)


def test_full_registry_impact_bounded_and_deduplicated():
    def make(prefix):
        return draft(extra=[record(f"{prefix}-{i}") for i in range(6)],
                     rules=[{**broad_allow(),"name":f"Rule {i}","resource":f"repo/{prefix}-{i}"} for i in range(10)],
                     probes=[{"name":f"Probe {i}","agent_id":"research-bot","action":"unknown_tool",
                              "resource":f"docs/{prefix}-{i}","expected":"block"} for i in range(10)])
    seen=[]
    original=ProfilePolicy.evaluate
    def track(self,request):
        seen.append((self.profile.identifier(),request.agent_id,request.action,request.resource,request.destination))
        return original(self,request)
    with patch.object(ProfilePolicy,"evaluate",track):
        result=compare_profiles(PolicyEngine(),make("old"),make("new"))
    assert result.evaluated_scopes<=MAX_SCOPES==126
    assert len(seen)==len(set(seen))==2*result.evaluated_scopes
    assert result.proposed_consistent


def test_impact_blocks_preview_if_new_identity_has_unexpected_allow():
    original=ProfilePolicy.evaluate
    def regression(self,request):
        d=original(self,request)
        if request.agent_id=="operations-bot" and request.action=="read_branch":
            return replace(d,verdict=Verdict.ALLOW)
        return d
    with patch.object(ProfilePolicy,"evaluate",regression):
        r=compare_profiles(PolicyEngine(),PolicyProfile(),draft(extra=[record("operations-bot")]))
    assert not r.proposed_consistent and not r.proposed_matrix.consistent


def test_api_enforces_registry_and_assessment_verifies_suspension(tmp_path,monkeypatch):
    g=Gateway(PolicyEngine(),AuditLog(tmp_path/"audit.jsonl"))
    monkeypatch.setattr(api,"gateway",g)
    monkeypatch.setattr(api,"PUBLIC_DEMO",False)
    p=draft(suspend=True,inspect_repository=False,inspect_branch=False,rules=[broad_allow()])
    client=private_client(api.app)
    with patch("sentinel.gateway.execute") as execute:
        matrix=client.post("/agents/matrix",json=p.model_dump(mode="json"))
        assert matrix.status_code==200 and matrix.json()["allowed"]==2
        assert not g.audit.path.exists()
        approve_profile(client, p)
        decision=client.post("/policy/evaluate",json={"scenario":"safe","profile":p.model_dump(mode="json")}).json()
        assert decision["verdict"]=="block" and not decision["executed"]
        assessment=client.post("/assess",json=p.model_dump(mode="json")).json()
        execute.assert_not_called()
    assert assessment["counts"]["fail"]==0 and assessment["adaptive"]["failed"]==0
    assert any(e["decision"]["rule_id"]=="agent-suspended" for e in g.audit.recent())


def test_public_matrix_and_registry_are_request_local(tmp_path,monkeypatch):
    monkeypatch.setattr(api,"PUBLIC_DEMO",True)
    monkeypatch.setattr(api,"PUBLIC_ORIGIN","https://demo.example")
    monkeypatch.setattr(api,"demo_store",DemoSessionStore())
    g=Gateway(PolicyEngine(),AuditLog(tmp_path/"private.jsonl"))
    monkeypatch.setattr(api,"gateway",g)
    a,b=public_client(api.app, "https://demo.example"),public_client(api.app, "https://demo.example")
    p=draft(suspend=True,extra=[record("operations-bot")])
    with patch("sentinel.gateway.execute") as execute:
        assert a.post("/agents/matrix",json=p.model_dump(mode="json")).json()["registered"]==3
        assert b.post("/agents/matrix",json={}).json()["registered"]==2
        assert a.post("/agents/matrix",json={},headers={"origin":"https://other.example"}).status_code==403
        approve_profile(a, p)
        assert a.post("/policy/evaluate",json={"scenario":"safe","profile":p.model_dump(mode="json")}).json()["verdict"]=="block"
        execute.assert_not_called()
    assert len(a.get("/events").json())==1 and b.get("/events").json()==[]
    assert not g.audit.path.exists()


def test_agent_dashboard_controls_present():
    html=api.index()
    for element in ("view-agents","agent-rows","agent-form","matrix-rows","matrix-verify","agent-review","impact-agents","audit-agent"):
        assert f'id="{element}"' in html


def test_suspended_assessor_prevents_private_connector_execution(tmp_path):
    data=PolicyProfile().model_dump(mode="json")
    data["agents"][1]["enabled"]=False
    p=PolicyProfile.model_validate(data)
    g=Gateway(ProfilePolicy(PolicyEngine(),p),AuditLog(tmp_path/"audit.jsonl"))
    with patch("sentinel.gateway.execute") as execute:
        d=g.handle(ActionRequest(agent_id="sentinel-assessor",task="Verify main",
                                 action="read_branch",resource="repo/sentinel/branches/main"))
        execute.assert_not_called()
    assert d.verdict==Verdict.BLOCK and d.rule_id=="agent-suspended" and not d.executed
