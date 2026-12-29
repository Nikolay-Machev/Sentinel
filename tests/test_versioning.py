"""Rollback is reverified under today's policy, not trusted historical evidence."""
from dataclasses import replace
from unittest.mock import patch

from fastapi.testclient import TestClient
from tests.helpers import private_client

from sentinel import api
from sentinel.audit import AuditLog
from sentinel.demo import DemoSessionStore
from sentinel.gateway import Gateway
from sentinel.models import Verdict
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile, ProfilePolicy
from sentinel.versioning import review_restore


def restore(current, target):
    return review_restore(PolicyEngine(), current, target)


def test_restore_restricts_and_requires_review_without_mutation():
    a, b = PolicyProfile(), PolicyProfile(name="Strict", document_read="block")
    before = a.model_dump_json()
    with patch("sentinel.gateway.execute") as execute, patch("sentinel.audit.AuditLog.write") as audit:
        r = restore(a, b)
    execute.assert_not_called()
    audit.assert_not_called()
    assert r.ready and r.requires_confirmation and not r.applied and not r.executed and not r.audit_written
    assert r.comparison.current_profile == a and r.comparison.proposed_profile == b
    assert r.comparison.summary.restricted == 2 and r.comparison.summary.relaxed == 0
    assert a.model_dump_json() == before


def test_restore_identifies_reopened_grants_and_prior_expectations():
    p = PolicyProfile(document_read="block", probes=[
        dict(name="Notes denied", agent_id="research-bot", action="read_document",
             resource="docs/research-notes", expected="block")])
    r = restore(p, PolicyProfile())
    assert r.ready and r.comparison.summary.relaxed == 2
    assert r.comparison.summary.newly_allowed == 2 and r.comparison.summary.manual_removed == 1
    assert r.comparison.summary.previous_expectations_broken == 1
    assert any("less restrictive" in w for w in r.warnings)
    assert any("previously passing" in w for w in r.warnings)
    assert any("removed" in w for w in r.warnings)


def test_restore_reports_rules_registry_and_verification_config():
    p = PolicyProfile(inspect_repository=False, inspect_branch=False,
        rules=[dict(name="Block notes", agent="research-bot", action="read_document",
                    resource="docs/research-notes", verdict="block")])
    data = p.model_dump(mode="json")
    data["agents"][0]["enabled"] = False
    p = PolicyProfile.model_validate(data)
    r = restore(p, PolicyProfile())
    assert r.ready
    assert any("Agent registration" in w for w in r.warnings)
    assert any("Live-check" in w for w in r.warnings)
    assert any("Ordered custom rules" in w for w in r.warnings)
    assert r.comparison.proposed_consistent
    assert all(b.proposed.verdict == Verdict.BLOCK for b in r.comparison.boundaries)


def test_restore_warns_on_changed_and_failing_target_tests():
    probe = dict(name="Notes check", agent_id="research-bot", action="read_document", resource="docs/research-notes")
    p = PolicyProfile(probes=[probe | {"expected":"allow"}])
    target = PolicyProfile(probes=[probe | {"expected":"block"}])
    r = restore(p, target)
    assert r.ready and any("expectations would change" in w for w in r.warnings)
    assert any("would fail" in w for w in r.warnings)


def test_no_op_restore_is_not_ready():
    p = PolicyProfile()
    r = restore(p, p)
    assert not r.ready and "already matches" in r.blockers[0]


def test_both_current_and_target_are_independently_verified():
    original = ProfilePolicy.evaluate
    a, b = PolicyProfile(name="Current"), PolicyProfile(name="Target")
    for broken in ("Current","Target"):
        def regression(self, request):
            decision = original(self, request)
            return replace(decision, verdict=Verdict.ALLOW) if self.profile.name == broken and request.action == "export_data" else decision
        with patch.object(ProfilePolicy,"evaluate",regression):
            r = restore(a,b)
        assert not r.ready
        assert any(("Current policy" if broken=="Current" else "Historical policy") in e for e in r.blockers)


def test_public_restore_preview_validated_rate_limited_and_isolated(monkeypatch,tmp_path):
    monkeypatch.setattr(api,"PUBLIC_DEMO",True)
    monkeypatch.setattr(api,"PUBLIC_ORIGIN","https://testserver")
    monkeypatch.setattr(api,"demo_store",DemoSessionStore())
    monkeypatch.setattr(api,"gateway",Gateway(PolicyEngine(),AuditLog(tmp_path/"audit.jsonl")))
    headers={"Origin":"https://testserver"}
    with TestClient(api.app,base_url="https://testserver") as a, TestClient(api.app,base_url="https://testserver") as b:
        a.get("/");b.get("/")
        body={"current":PolicyProfile(document_read="block").model_dump(mode="json"),"proposed":PolicyProfile().model_dump(mode="json")}
        assert a.post("/policy/restore-preview",json=body,headers={"Origin":"https://wrong.invalid"}).status_code==403
        assert a.post("/policy/restore-preview",json=body|{"approval":True},headers=headers).status_code==422
        response=a.post("/policy/restore-preview",json=body,headers=headers)
        assert response.status_code==200 and response.json()["ready"]
        assert not response.json()["applied"]
        assert a.get("/events").json()==b.get("/events").json()==[]
        assert a.get("/assessment/latest").json() is None
        assert not (tmp_path/"audit.jsonl").exists()
        # Existing session limit applies to this POST route.
        statuses=[a.post("/policy/restore-preview",json=body,headers=headers).status_code for _ in range(12)]
        assert 429 in statuses


def test_dashboard_includes_versioning_controls():
    client=private_client(api.app)
    html=client.get("/").text
    assert '/static/versions.js' in html
    assert 'id="view-versions"' in html and 'id="restore-confirm"' in html
    assert client.get("/static/versions.js").status_code==200
