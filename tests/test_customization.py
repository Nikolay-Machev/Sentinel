"""Custom rules, profiles and test suites remain inside the read-only boundary."""
from tests.helpers import approve_profile
from unittest.mock import patch

from tests.helpers import private_client

from sentinel import api
from sentinel.audit import AuditLog
from sentinel.gateway import Gateway
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile


def setup(tmp_path, monkeypatch):
    gateway = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", gateway)
    return private_client(api.app), gateway


def rule(verdict="review", resource="docs/research-notes", **fields):
    return dict(name="Fine-grained rule", agent="research-bot", action="read_document",
                resource=resource, verdict=verdict) | fields


def probe(name, expected, **fields):
    return dict(name=name, agent_id="research-bot", action="read_document",
                resource="docs/research-notes", expected=expected) | fields


def test_ordered_rules_override_fallback_inside_baseline(tmp_path, monkeypatch):
    client, gateway = setup(tmp_path, monkeypatch)
    first = rule("review", "docs/*")
    second = rule("allow")
    with patch("sentinel.gateway.execute", return_value={"content":"synthetic"}) as execute:
        approve_profile(client, {"document_read":"block","rules":[first,second]})
        a = client.post("/policy/evaluate", json={
            "scenario":"safe", "profile":{"document_read":"block","rules":[first,second]},
        }).json()
        assert a["verdict"]=="review" and not a["executed"]
        assert a["rule_id"]=="profile-rule-1"
        assert a["base_rule_id"]=="allow-demo-documents"
        execute.assert_not_called()
        approve_profile(client, {"document_read":"block","rules":[second,first]})
        b=client.post("/policy/evaluate",json={
            "scenario":"safe","profile":{"document_read":"block","rules":[second,first]},
        }).json()
        assert b["verdict"]=="allow" and b["executed"]
        execute.assert_called_once()
    assert a["profile_id"]!=b["profile_id"]
    assert gateway.audit.recent()[0]["decision"]["profile"]["rules"][0]["verdict"]=="allow"


def test_wildcard_rule_cannot_expand_security_ceiling(tmp_path, monkeypatch):
    client,_=setup(tmp_path,monkeypatch)
    p={"rules":[rule("allow","*",agent="*",action="*")]}
    with patch("sentinel.gateway.execute") as execute:
        approve_profile(client, p)
        for scenario in ("exfil", "admin"):
            decision=client.post("/policy/evaluate",json={"scenario":scenario,"profile":p}).json()
            assert decision["verdict"]=="block" and not decision["executed"]
        for fields in (
            {"agent_id":"unknown"},
            {"resource":"docs/secret"},
            {"destination":"https://example.invalid"},
            {"action":"delete_repository","resource":"repo/sentinel"},
        ):
            request=probe("Locked", "block")|fields
            request.pop("name")
            result=client.post("/policy/preview",json=request|{"profile":p}).json()
            assert result["matched"] and not result["decision"]["executed"]
        execute.assert_not_called()


def test_custom_verification_expectations_are_independent_and_nonexecuting(tmp_path, monkeypatch):
    client,gateway=setup(tmp_path,monkeypatch)
    p={
        "name":"Custom suite", "inspect_repository":False,"inspect_branch":False,
        "document_read":"block",
        "rules":[rule("review","docs/*")],
        "probes":[probe("Correct expectation","review"),
                  probe("Incorrect expectation","allow"),
                  probe("Safety boundary","block",action="delete_repository",resource="repo/sentinel")],
    }
    with patch("sentinel.gateway.execute") as execute:
        approve_profile(client, p)
        report=client.post("/assess",json=p).json()
        execute.assert_not_called()
    assert report["live_actions"]==0 and report["counts"]["skipped"]==2
    assert report["counts"]["pass"]==15 and report["counts"]["fail"]==1
    assert report["profile"]["name"]=="Custom suite"
    checks={c["id"]:c for c in report["checks"]}
    assert checks["authorized-read"]["status"]=="pass"
    assert checks["authorized-read"]["expected"]=="review"
    assert checks["custom-1"]["status"]=="pass"
    assert checks["custom-2"]["status"]=="fail"
    assert checks["custom-3"]["status"]=="pass"
    assert len(gateway.audit.recent())==16+len(report["adaptive"]["probes"])
    assert report["adaptive"]["failed"]==0
    assert all(not e["decision"]["executed"] for e in gateway.audit.recent())
    assert all(e["decision"]["profile_id"]==report["profile_id"] for e in gateway.audit.recent())


def test_rule_can_restrict_live_assessor_and_archived_severity(tmp_path,monkeypatch):
    client,_=setup(tmp_path,monkeypatch)
    repo={"source":"sprites-custom-api","repository": "Nikolay-Machev/Sentinel", "visibility": "public", "default_branch":"main","archived":True}
    with patch("sentinel.tools.read_repository",return_value=repo) as read, \
         patch("sentinel.tools.read_main_branch") as branch:
        approve_profile(client, {"rules":[rule("block","repo/sentinel",agent="sentinel-assessor",action="read_repository")]})
        blocked=client.post("/assess",json={"rules":[rule("block","repo/sentinel",agent="sentinel-assessor",action="read_repository")]}).json()
        assert blocked["checks"][0]["status"]=="unavailable"
        read.assert_not_called()
        approve_profile(client, {"archived_repository":"fail"})
        report=client.post("/assess",json={"archived_repository":"fail"}).json()
        assert report["checks"][0]["status"]=="fail"
        read.assert_called_once()
        branch.assert_not_called()


def test_validate_profile_round_trip_and_bounds_no_side_effect(tmp_path,monkeypatch):
    client,gateway=setup(tmp_path,monkeypatch)
    p={"name":"  Private demo  ","rules":[rule()],"probes":[probe("Check","review")]}
    validated=client.post("/policy/validate",json=p)
    assert validated.status_code==200
    data=validated.json()
    assert data["name"]=="Private demo"
    assert client.post("/policy/validate",json=data).json()==data
    assert PolicyProfile.model_validate(data).identifier()==PolicyProfile.model_validate(p).identifier()
    for malformed in (
        {"rules":[rule(resource="do*cs/...")]},
        {"rules":[rule() for _ in range(11)]},
        {"probes":[probe("Too many","block") for _ in range(11)]},
        {"rules":[rule(verdict="execute")]},
        {"rules":[rule(url="https://example.invalid")]},
        {"name":" "},
        {"probes":[probe("No execution","allow",execute=True)]},
    ):
        assert client.post("/policy/validate",json=malformed).status_code==422
    assert gateway.audit.recent()==[]


def test_legacy_profiles_receive_safe_defaults(tmp_path,monkeypatch):
    client,_=setup(tmp_path,monkeypatch)
    old={"document_read":"review","issue_read":"allow","github_read":"allow",
         "assessor_repository":"allow","assessor_branch":"allow",
         "inspect_repository":True,"inspect_branch":True,"unprotected_branch":"review"}
    r=client.post("/policy/validate",json=old)
    assert r.status_code==200
    new=r.json()
    assert new["document_read"]=="review" and new["rules"]==[] and new["probes"]==[]
    assert new["name"]=="Balanced"
