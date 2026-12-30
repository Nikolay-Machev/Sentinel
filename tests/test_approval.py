"""Server approval authority, durability, rejection and isolation regressions."""
from unittest.mock import patch

import pytest

from sentinel import api
from sentinel.approval import PolicyState, ReviewRequest, ApproveRequest, ApprovalConflict, REVIEW_TTL
from sentinel.audit import AuditLog
from sentinel.demo import DemoSessionStore
from sentinel.gateway import Gateway
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile
from tests.helpers import approve_profile, private_client, public_client


def setup(tmp_path, monkeypatch):
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", g)
    return private_client(api.app), g


def review(client, proposed):
    active = client.get("/policy/active").json()
    binding = {k: active[k] for k in ("state_id", "revision")}
    r = client.post("/policy/change-preview", json=binding | {"proposed": proposed})
    assert r.status_code == 200, r.text
    plan = r.json()
    return plan, binding | {"review_id": plan["review_id"], "confirm": True,
                            "acknowledgements": plan["required_acknowledgements"]}


def test_unapproved_profile_is_rejected_before_any_tool_or_audit(tmp_path, monkeypatch):
    c, g = setup(tmp_path, monkeypatch)
    approve_profile(c, {"document_read": "block", "inspect_repository": False, "inspect_branch": False})
    with patch("sentinel.gateway.execute") as execute:
        assert c.post("/policy/evaluate", json={"scenario": "safe", "profile": {}}).status_code == 409
        assert c.post("/assess", json={}).status_code == 409
        assert c.post("/evaluate", json={"agent_id": "research-bot", "task": "test",
                      "action": "read_document", "resource": "docs/research-notes"}).json()["verdict"] == "block"
        assert c.post("/policy/evaluate", json={"scenario": "safe"}).json()["verdict"] == "block"
        execute.assert_not_called()
    assert len(g.audit.recent()) == 2


def test_review_is_nonexecuting_exact_and_single_use(tmp_path, monkeypatch):
    c, g = setup(tmp_path, monkeypatch)
    with patch("sentinel.gateway.execute") as execute:
        plan, payload = review(c, {"document_read": "block"})
        assert plan["ready"] and plan["expires_in_seconds"] == REVIEW_TTL
        assert c.get("/policy/active").json()["revision"] == 1
        assert c.post("/policy/approve", json=payload | {"confirm": False}).status_code == 409
        assert c.post("/policy/approve", json=payload | {"proposed": {}}).status_code == 422
        result = c.post("/policy/approve", json=payload)
        assert result.status_code == 200
        assert result.json()["revision"] == 2 and result.json()["profile"]["document_read"] == "block"
        assert result.json()["approval_id"]
        assert c.post("/policy/approve", json=payload).status_code == 409
        execute.assert_not_called()
    assert not g.audit.path.exists()


def test_risk_acknowledgements_required_and_old_reviews_invalidated(tmp_path, monkeypatch):
    c, _ = setup(tmp_path, monkeypatch)
    approve_profile(c, {"document_read": "block"})
    old, p1 = review(c, {})
    new, p2 = review(c, {"document_read": "review"})
    assert old["warnings"] and new["warnings"]
    assert c.post("/policy/approve", json=p1).status_code == 409
    assert c.post("/policy/approve", json=p2 | {"acknowledgements": []}).status_code == 409
    assert c.post("/policy/approve", json=p2).status_code == 200
    noop, _ = review(c, {"document_read": "review"})
    assert not noop["ready"] and noop["review_id"] is None


def test_review_expires_and_reverification_rejects_inconsistent_result(tmp_path, monkeypatch):
    c, g = setup(tmp_path, monkeypatch)
    _, payload = review(c, {"document_read": "block"})
    with patch("sentinel.approval.time.monotonic", return_value=10**12):
        assert c.post("/policy/approve", json=payload).status_code == 409
    _, payload = review(c, {"document_read": "block"})
    # Change the verifier's trusted baseline after preview.
    g.policy.default = "review"
    assert c.post("/policy/approve", json=payload).status_code == 409
    assert c.get("/policy/active").json()["revision"] == 1
    # A baseline inconsistent with the independent oracle cannot issue a review.
    blocked, _ = review(c, {"document_read": "block"})
    assert not blocked["ready"] and blocked["review_id"] is None


def test_private_file_round_trip_stale_state_and_failed_write(tmp_path):
    path = tmp_path / "active.json"
    baseline = PolicyEngine()
    state = PolicyState(path, baseline)
    active = state.snapshot()
    result = state.review(baseline, ReviewRequest(state_id=active.state_id, revision=1,
                                                  proposed=PolicyProfile(document_read="block")))
    approval = ApproveRequest(state_id=active.state_id, revision=1, review_id=result.review_id,
                              confirm=True, acknowledgements=result.required_acknowledgements)
    with patch("sentinel.approval.os.replace", side_effect=OSError):
        with pytest.raises(ApprovalConflict):
            state.approve(baseline, approval)
    assert state.snapshot().revision == 1 and not path.exists()
    result = state.review(baseline, ReviewRequest(state_id=active.state_id, revision=1,
                                                  proposed=PolicyProfile(document_read="block")))
    receipt = state.approve(baseline, approval.model_copy(update={"review_id": result.review_id}))
    restarted = PolicyState(path, baseline)
    assert restarted.snapshot().revision == 2 and restarted.snapshot().profile == receipt.profile
    assert restarted.snapshot().state_id != active.state_id
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ApprovalConflict):
        restarted.approve(baseline, approval)
    path.write_text("{}")
    with pytest.raises(RuntimeError):
        PolicyState(path, baseline)


def test_approval_cannot_race_enforced_action():
    baseline = PolicyEngine()
    state = PolicyState()
    active = state.snapshot()
    with state.enforce(baseline):
        with pytest.raises(ApprovalConflict):
            state.review(baseline, ReviewRequest(state_id=active.state_id, revision=1,
                                                  proposed=PolicyProfile(document_read="block")))


def test_public_state_isolated_and_private_file_untouched(tmp_path, monkeypatch):
    _, g = setup(tmp_path, monkeypatch)
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://demo.example")
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    path = tmp_path / "private-policy.json"
    monkeypatch.setattr(api, "private_policy_state", PolicyState(path, g.policy))
    a, b = (public_client(api.app, "https://demo.example") for _ in range(2))
    plan, payload = review(a, {"document_read": "block"})
    assert b.post("/policy/approve", json=payload).status_code == 409
    assert a.post("/policy/approve", json=payload).status_code == 200
    assert a.get("/policy/active").json()["profile"]["document_read"] == "block"
    assert b.get("/policy/active").json()["profile"]["document_read"] == "allow"
    assert api.private_policy_state.snapshot().revision == 1 and not path.exists()
    with patch("sentinel.tools.read_repository") as read:
        assert a.post("/policy/evaluate", json={"scenario": "github"}).json()["executed"] is False
        read.assert_not_called()
