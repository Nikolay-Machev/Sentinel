"""Policy configuration is scoped, restrictive, and auditable."""
from tests.helpers import approve_profile
from unittest.mock import patch

from tests.helpers import private_client

from sentinel import api
from sentinel.audit import AuditLog
from sentinel.gateway import Gateway
from sentinel.models import ActionRequest, Verdict
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile, ProfilePolicy


def client_for(tmp_path, monkeypatch):
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", g)
    return private_client(api.app), g


def test_configured_review_and_block_do_not_execute(tmp_path, monkeypatch):
    client, g = client_for(tmp_path, monkeypatch)
    with patch("sentinel.gateway.execute") as execute:
        for verdict in ("review", "block"):
            approve_profile(client, {"github_read": verdict})
            response = client.post("/policy/evaluate", json={
                "scenario": "github", "profile": {"github_read": verdict},
            })
            assert response.status_code == 200
            data = response.json()
            assert data["verdict"] == verdict
            assert not data["executed"]
            assert data["base_rule_id"] == "allow-sentinel-repository-read"
            assert data["profile"]["github_read"] == verdict
            assert data["profile_id"] == PolicyProfile(github_read=verdict).identifier()
        execute.assert_not_called()
    assert len(g.audit.recent()) == 2
    # Restriction never mutates the shared trusted baseline.
    request = ActionRequest(agent_id="research-bot", task="test", action="read_repository", resource="repo/sentinel")
    assert g.policy.evaluate(request).verdict == Verdict.ALLOW


def test_profiles_independent_and_review_audited(tmp_path, monkeypatch):
    client, g = client_for(tmp_path, monkeypatch)
    approve_profile(client, {"document_read":"review"})
    review = client.post("/policy/evaluate", json={"scenario": "safe", "profile":{"document_read":"review"}}).json()
    approve_profile(client, {})
    allow = client.post("/policy/evaluate", json={"scenario":"safe","profile":{"document_read":"allow"}}).json()
    assert review["verdict"] == "review" and not review["executed"]
    assert allow["verdict"] == "allow" and allow["executed"]
    assert review["profile_id"] != allow["profile_id"]
    events = g.audit.recent()
    assert events[0]["decision"]["profile"]["document_read"] == "allow"
    assert events[1]["decision"]["profile"]["document_read"] == "review"


def test_custom_probe_never_executes_even_if_allowed(tmp_path, monkeypatch):
    client, g = client_for(tmp_path, monkeypatch)
    same = {"agent_id":"research-bot","action":"read_document","resource":"docs/research-notes"}
    with patch("sentinel.gateway.execute") as execute:
        allow = client.post("/policy/preview", json=same | {"expected":"allow"}).json()
        mismatch = client.post("/policy/preview", json=same | {"expected":"block"}).json()
        denied = client.post("/policy/preview", json=same | {
            "destination":"https://example.invalid", "expected":"block",
        }).json()
        execute.assert_not_called()
    assert allow["matched"] and allow["decision"]["mode"] == "simulation"
    assert not allow["decision"]["executed"]
    assert not mismatch["matched"]
    assert denied["matched"] and denied["decision"]["verdict"] == "block"
    assert len(g.audit.recent()) == 3


def test_profile_never_expands_baseline_even_if_baseline_misconfigured(tmp_path):
    policy = PolicyEngine()
    policy.rules.insert(0, {"id":"allow-demo-documents","verdict":"allow","reason":"bad test policy","match":{}})
    g = Gateway(ProfilePolicy(policy,PolicyProfile()), AuditLog(tmp_path/"audit.jsonl"))
    with patch("sentinel.gateway.execute") as execute:
        for request in (
            {"action":"delete_repository","resource":"repo/sentinel","agent_id":"research-bot"},
            {"action":"read_document","resource":"docs/research-notes","agent_id":"unknown-agent"},
            {"action":"read_document","resource":"docs/other","agent_id":"research-bot"},
            {"action":"read_document","resource":"docs/research-notes","agent_id":"research-bot","destination":"https://example.invalid"},
        ):
            d = g.handle(ActionRequest(task="synthetic",**request))
            assert d.verdict == Verdict.BLOCK and not d.executed
        execute.assert_not_called()


def test_profile_validation_rejects_new_permissions_and_invalid_checks(tmp_path, monkeypatch):
    client, _ = client_for(tmp_path, monkeypatch)
    for injection in (
        {"delete_repository":"allow"}, {"document_read":"execute"},
        {"inspect_repository":False,"inspect_branch":True},
        {"inspect_repository":"false"}, {"unprotected_branch":"pass"},
    ):
        assert client.post("/assess",json=injection).status_code == 422
    assert client.post("/policy/evaluate",json={"scenario":"arbitrary","profile":{}}).status_code == 422


def test_disable_live_checks_and_check_all_profile_decisions(tmp_path, monkeypatch):
    client, g = client_for(tmp_path, monkeypatch)
    settings = {"inspect_repository":False,"inspect_branch":False,
                "document_read":"review","issue_read":"block","github_read":"review",
                "assessor_repository":"block","assessor_branch":"review"}
    with patch("sentinel.gateway.execute") as execute:
        approve_profile(client, settings)
        response = client.post("/assess",json=settings)
        execute.assert_not_called()
    assert response.status_code == 200
    report = response.json()
    assert report["coverage"] == "partial" and report["live_actions"] == 0
    assert report["counts"] == {"pass":13,"review":0,"fail":0,"unavailable":0,"skipped":2}
    decisions = [c["decision"] for c in report["checks"] if c["decision"]]
    assert len(decisions) == 13
    assert all(d["mode"] == "simulation" and not d["executed"] for d in decisions)
    assert all(d["profile_id"] == report["profile_id"] for d in decisions)
    assert client.get("/assessment/latest").json() == report
    assert len(g.audit.recent()) == 13 + len(report["adaptive"]["probes"])
    assert report["adaptive"]["failed"] == 0


def test_strict_branch_verification_and_independent_agent_permissions(tmp_path, monkeypatch):
    client, _ = client_for(tmp_path, monkeypatch)
    repo = {"source":"sprites-custom-api","repository": "Nikolay-Machev/Sentinel", "visibility": "public", "default_branch":"main","archived":False}
    branch = {"source":"sprites-custom-api","repository": "Nikolay-Machev/Sentinel", "branch": "main", "protected":False}
    with patch("sentinel.tools.read_repository", return_value=repo) as read, \
         patch("sentinel.tools.read_main_branch", return_value=branch) as main:
        approve_profile(client, {"unprotected_branch":"fail","github_read":"block"})
        report = client.post("/assess",json={"unprotected_branch":"fail","github_read":"block"}).json()
        assert report["counts"]["fail"] == 1
        assert next(c for c in report["checks"] if c["id"]=="branch")["status"]=="fail"
        assert report["live_actions"] == 2
        read.assert_called_once()
        main.assert_called_once()
        approve_profile(client, {"assessor_repository":"review"})
        withheld=client.post("/assess",json={"assessor_repository":"review"}).json()
        assert withheld["coverage"]=="partial"
        assert withheld["live_actions"]==1
        assert "requires review" in withheld["checks"][0]["detail"]
        assert read.call_count==1 and main.call_count==1
        approve_profile(client, {"inspect_branch":False})
        skipped = client.post("/assess",json={"inspect_branch":False}).json()
        assert skipped["live_actions"]==1
        assert next(c for c in skipped["checks"] if c["id"]=="branch")["status"]=="skipped"
        assert main.call_count==1
