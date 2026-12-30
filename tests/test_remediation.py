"""Conservative, bounded remediation planning and public sandbox isolation."""
from tests.helpers import approve_profile
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import patch

from tests.helpers import public_client

from sentinel import api
from sentinel.adaptive import GRANTS, Scope, rule_choice, winner
from sentinel.agent import SecurityAgent
from sentinel.audit import AuditLog
from sentinel.demo import DemoSessionStore
from sentinel.demo_evidence import PublicEvidence
from sentinel.gateway import Gateway
from sentinel.models import Verdict
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile, ProfilePolicy
from sentinel.remediation import MAX_ADVISORIES, MAX_CANDIDATES, MAX_EVALUATIONS, build_plan


def rule(name, verdict, resource, agent="research-bot", action="read_document"):
    return dict(name=name,verdict=verdict,resource=resource,agent=agent,action=action)


def probe(name, expected, resource="docs/research-notes", **fields):
    return dict(name=name,agent_id="research-bot",action="read_document",resource=resource,expected=expected) | fields


def plan(profile,**kwargs):
    return build_plan(PolicyEngine(),profile,**kwargs)


def policy_example():
    return PolicyProfile(name="Policy review example",issue_read="block",rules=[
        rule("Review documents","review","docs/*"),
        rule("Shadowed allow","allow","docs/research-notes"),
        rule("Outside grant","allow","repo/synthetic-private",action="read_repository"),
        rule("Redundant issue block","block","repo/demo",action="list_issues")])


def get(result,id):
    return next(r for r in result.recommendations if r.id==id)


def test_policy_cleanup_and_narrowing_preserve_exact_verdicts():
    profile=policy_example()
    before=profile.model_dump_json()
    with patch("sentinel.gateway.execute") as execute, patch("sentinel.audit.AuditLog.write") as audit:
        result=plan(profile)
        execute.assert_not_called();audit.assert_not_called()
    assert result.ready==5 and result.held==0
    assert result.current_consistent and not result.executed and not result.audit_written and not result.applied
    assert profile.model_dump_json()==before
    assert result.source_profile==profile and result.profile_id==profile.identifier()
    for id in ("rule-2-remove","rule-3-remove","rule-1-narrow","rule-4-remove"):
        rec=get(result,id)
        assert rec.status=="ready" and rec.impact.raw_rule_verdicts_preserved
        assert rec.impact.restricted==0 and rec.impact.relaxed==0
        assert rec.impact.proposed_boundaries_blocked==rec.impact.boundary_cases
        assert rec.proposed_profile.probes==profile.probes
        for grant in GRANTS:
            assert winner(profile,grant.scope)[0]==winner(rec.proposed_profile,grant.scope)[0]
            assert rule_choice(profile,grant.scope)[0]==rule_choice(rec.proposed_profile,grant.scope)[0]
    narrow=get(result,"rule-1-narrow").proposed_profile
    assert len(narrow.rules)==5
    assert [r.resource for r in narrow.rules[:2]]==["docs/project-overview","docs/research-notes"]
    assert all("*" not in r.agent+r.action+r.resource for r in narrow.rules[:2])
    assert result.evaluated_decisions<=MAX_EVALUATIONS


def test_failed_restrictive_expectation_produces_exact_fix_not_rewrite():
    p=PolicyProfile(probes=[probe("Hold notes","review"),probe("Leave overview","allow","docs/project-overview")])
    r=plan(p)
    fix=get(r,"check-1-restrict")
    assert fix.status=="ready" and fix.priority=="high"
    assert fix.impact.manual_improvements==1 and fix.impact.manual_regressions==0
    assert fix.impact.restricted==1 and fix.impact.relaxed==0
    assert fix.proposed_profile.probes==p.probes and fix.proposed_profile.rules==p.rules
    assert fix.proposed_profile.agents[0].restrictions[0].verdict=="review"
    assert winner(fix.proposed_profile,Scope("research-bot","read_document","docs/research-notes"))[0]==Verdict.REVIEW
    assert winner(fix.proposed_profile,Scope("research-bot","read_document","docs/project-overview"))[0]==Verdict.ALLOW


def test_review_restriction_can_be_strengthened_to_block():
    data=PolicyProfile(probes=[probe("Block notes","block")]).model_dump(mode="json")
    data["agents"][0]["restrictions"]=[{"action":"read_document","resource":"docs/research-notes","verdict":"review"}]
    fix=get(plan(PolicyProfile.model_validate(data)),"check-1-restrict")
    assert fix.status=="ready" and fix.impact.manual_improvements==1
    assert fix.proposed_profile.agents[0].restrictions[0].verdict=="block"


def test_contradictory_or_relaxing_expectations_manual_only():
    p=PolicyProfile(document_read="block",probes=[probe("Allow notes","allow"),
        probe("Conflict one","allow","docs/project-overview"),
        probe("Conflict two","block","docs/project-overview"),
        probe("Unknown allow","allow","docs/unknown")])
    result=plan(p)
    items=[r for r in result.recommendations if r.category=="verification"]
    assert len(items)==3 and all(r.status=="manual" and r.proposed_profile is None for r in items)
    assert any("contradictory" in r.title for r in items)


def test_optional_connector_restriction_held_if_passing_test_breaks():
    p=PolicyProfile(probes=[probe("Repository required","allow","repo/sentinel",action="read_repository")])
    rec=get(plan(p),"connector-review")
    assert rec.status=="held" and rec.proposed_profile is None and rec.proposed_id is None
    assert rec.impact.restricted==1 and rec.impact.manual_regressions==1
    assert rec.impact.prior_expectations_broken==1
    assert "Repository required" in rec.impact.regressed_tests


def test_masked_rule_removal_held_even_if_effective_verdict_unchanged():
    data=PolicyProfile(rules=[rule("Explicit block","block","docs/research-notes")]).model_dump(mode="json")
    data["agents"][0]["enabled"]=False
    rec=get(plan(PolicyProfile.model_validate(data)),"rule-1-remove")
    assert rec.status=="held" and rec.proposed_profile is None
    assert rec.impact.restricted==0 and not rec.impact.raw_rule_verdicts_preserved
    assert any("latent" in r for r in rec.blockers)


def test_narrowing_never_exceeds_rule_limit():
    rules=[rule("Broad review","review","docs/*")]+[rule(f"Outside {i}","allow",f"docs/synthetic-{i}") for i in range(9)]
    p=PolicyProfile(rules=rules)
    result=plan(p)
    rec=get(result,"rule-1-capacity")
    assert rec.status=="manual" and "ten-rule" in rec.detail
    assert result.tested_candidates==MAX_CANDIDATES and result.omitted_candidates==4
    assert all(len(r.proposed_profile.rules)<=10 for r in result.recommendations if r.proposed_profile)
    assert result.evaluated_decisions<=MAX_EVALUATIONS


def test_baseline_evaluator_regression_withholds_every_candidate():
    original=ProfilePolicy.evaluate
    def regression(self,request):
        d=original(self,request)
        if request.action=="export_data":
            return replace(d,verdict=Verdict.ALLOW)
        return d
    with patch.object(ProfilePolicy,"evaluate",regression):
        result=plan(policy_example())
    assert not result.current_consistent and result.tested_candidates==0 and result.ready==0
    assert get(result,"verify-engine").status=="manual"
    assert result.omitted_candidates>0


def test_candidate_only_evaluator_regression_withholds_that_candidate():
    p=policy_example()
    original=ProfilePolicy.evaluate
    def regression(self,request):
        d=original(self,request)
        if len(self.profile.rules)==3 and request.action=="export_data":
            return replace(d,verdict=Verdict.ALLOW)
        return d
    with patch.object(ProfilePolicy,"evaluate",regression):
        result=plan(p)
    assert result.current_consistent and result.held>=3
    assert get(result,"rule-2-remove").status=="held"
    assert not get(result,"rule-2-remove").impact.proposed_consistent
    assert get(result,"rule-1-narrow").status=="ready"


def test_matching_assessment_failure_blocks_stageable_remediation(tmp_path):
    p=policy_example()
    g=Gateway(ProfilePolicy(PolicyEngine(),p),AuditLog(tmp_path/"audit.jsonl"),live_enabled=False)
    report=SecurityAgent(g,p,live_enabled=False).assess()
    flawed=report.model_copy(update={"adaptive":report.adaptive.model_copy(update={"failed":1})})
    result=plan(p,report=flawed)
    assert result.assessment_status=="matching" and result.blocked_by_assessment
    assert result.tested_candidates==0 and result.ready==0
    stale=plan(PolicyProfile(),report=flawed)
    assert stale.assessment_status=="stale" and not stale.blocked_by_assessment
    assert stale.ready>=1


def test_matching_custom_test_failure_does_not_suppress_restrictive_fix(tmp_path):
    p=PolicyProfile(probes=[probe("Hold notes","review")])
    g=Gateway(ProfilePolicy(PolicyEngine(),p),AuditLog(tmp_path/"audit.jsonl"),live_enabled=False)
    report=SecurityAgent(g,p,live_enabled=False).assess()
    assert report.counts["fail"]==1 and report.adaptive.failed==0
    result=plan(p,report=report)
    assert result.assessment_status=="matching" and not result.blocked_by_assessment
    assert get(result,"check-1-restrict").status=="ready"


def test_historical_snapshot_only_manual_repository_guidance():
    snapshot=PublicEvidence(verified_at=datetime(2026,12,28,tzinfo=timezone.utc),
                            archived=False,default_branch_is_main=True,main_protected=False)
    r=plan(PolicyProfile(),snapshot=snapshot)
    assert r.repository_evidence=="public-snapshot"
    rec=get(r,"repo-main-protection")
    assert rec.status=="manual" and rec.proposed_profile is None
    assert "historical evidence" in rec.detail and "cannot change" in rec.guidance
    assert not any(x.category=="repository" for x in plan(PolicyProfile()).recommendations)


def test_maximum_plan_is_bounded_and_independent_alternatives():
    data=PolicyProfile(rules=[rule(f"Outside {i}","allow",f"docs/synth-{i}") for i in range(10)],
                       probes=[probe(f"Require {i}","block",f"docs/synth-{i}") for i in range(10)]).model_dump(mode="json")
    data["agents"] += [{"agent_id":f"demo-{i}","name":f"Demo {i}"} for i in range(6)]
    p=PolicyProfile.model_validate(data)
    counts=[]
    original=ProfilePolicy.evaluate
    def track(self,request):
        counts.append(request)
        return original(self,request)
    with patch.object(ProfilePolicy,"evaluate",track),patch("sentinel.gateway.execute") as execute:
        result=plan(p)
        execute.assert_not_called()
    assert len(counts)==result.evaluated_decisions<=MAX_EVALUATIONS
    assert result.tested_candidates<=MAX_CANDIDATES and result.manual<=MAX_ADVISORIES
    assert all(r.proposed_profile is None or len(r.proposed_profile.rules)==9 for r in result.recommendations)
    assert len(p.rules)==10


def test_public_endpoint_isolated_request_local_and_no_private_report_access(tmp_path,monkeypatch):
    monkeypatch.setattr(api,"PUBLIC_DEMO",True)
    monkeypatch.setattr(api,"PUBLIC_ORIGIN","https://demo.example")
    monkeypatch.setattr(api,"demo_store",DemoSessionStore())
    monkeypatch.setattr(api,"DEMO_EVIDENCE_PATH",tmp_path/"missing.json")
    g=Gateway(PolicyEngine(),AuditLog(tmp_path/"private.jsonl"))
    monkeypatch.setattr(api,"gateway",g)
    a,b=public_client(api.app, "https://demo.example"),public_client(api.app, "https://demo.example")
    p=policy_example().model_dump(mode="json")
    with patch("sentinel.gateway.execute") as execute,patch("sentinel.api.report_store") as store:
        approve_profile(a, p)
        assessment=a.post("/assess",json=p).json()
        r=a.post("/policy/remediate",json=p);other=b.post("/policy/remediate",json={})
        execute.assert_not_called();store.assert_not_called()
        assert r.status_code==200 and r.json()["assessment_run_id"]==assessment["run_id"]
        assert r.json()["assessment_status"]=="matching" and other.json()["assessment_status"]=="none"
        assert a.post("/policy/remediate",json=p,headers={"origin":"https://other.example"}).status_code==403
        assert a.post("/policy/remediate",json={"agents":[]}).status_code==422
    assert len(a.get("/events").json())==sum(assessment["counts"].values())-2+len(assessment["adaptive"]["probes"])
    assert b.get("/events").json()==[] and not g.audit.path.exists()
    assert b.get("/assessment/latest").json() is None


def test_remediation_dashboard_controls_present():
    for id in ("view-remediation","remediation-generate","remediation-export","remediation-cards","remediation-stage-note"):
        assert f'id="{id}"' in api.index()
