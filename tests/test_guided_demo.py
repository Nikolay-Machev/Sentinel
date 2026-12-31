"""Exercise exactly the guided public flow against the real gateway/approval API."""
from copy import deepcopy
from unittest.mock import patch

from sentinel import api
from sentinel.approval import PolicyState
from sentinel.demo import MAX_SESSION_POSTS, MAX_SESSION_HEAVY
from tests.test_public_demo import setup, client


def test_guided_demo_uses_real_policy_and_stays_within_visitor_budget(tmp_path, monkeypatch):
    g = setup(tmp_path, monkeypatch)
    path = tmp_path / "operator-policy.json"
    monkeypatch.setattr(api, "private_policy_state", PolicyState(path, g.policy))
    a, b = client(), client()
    assert 'id="view-tour"' in a.get("/").text
    assert a.get("/static/tour.js").status_code == 200
    initial = a.get("/policy/active").json()
    draft = deepcopy(initial["profile"])
    binding = {k: initial[k] for k in ("state_id", "revision")}

    def post(url, payload):
        response = a.post(url, json=payload)
        assert response.status_code == 200, response.text
        return response.json()

    def decision(scenario, profile):
        return post("/policy/evaluate", {"scenario": scenario, "profile": profile})

    with patch("sentinel.tools.read_repository") as read, patch("sentinel.tools.read_main_branch") as branch:
        before = decision("safe", initial["profile"])
        assert before["verdict"] == "allow" and before["executed"]
        assert before["profile_id"] == initial["profile_id"]
        assert before["policy_binding"]["baseline_digest"] == initial["baseline_digest"]
        assert before["adapter_kind"] == "synthetic" and before["execution_status"] == "succeeded"
        export = decision("exfil", initial["profile"])
        assert export["verdict"] == "block" and not export["executed"]
        assert export["execution_status"] == "not_attempted" and export["mode"] == "enforced"
        agent = next(a for a in draft["agents"] if a["agent_id"] == "research-bot")
        agent["restrictions"].append({"action": "read_document", "resource": "docs/research-notes", "verdict": "block"})
        review = post("/policy/change-preview", binding | {"proposed": draft})
        assert review["ready"]
        assert a.get("/policy/active").json()["revision"] == initial["revision"]
        receipt = post("/policy/approve", binding | {"review_id": review["review_id"], "confirm": True,
                       "acknowledgements": review["required_acknowledgements"]})
        assert receipt["revision"] == initial["revision"] + 1
        assert receipt["profile"] == draft
        after = decision("safe", receipt["profile"])
        assert after["verdict"] == "block" and not after["executed"]
        assert after["execution_status"] == "not_attempted"
        assert after["profile_id"] == receipt["profile_id"]
        assert after["policy_binding"]["baseline_digest"] == receipt["baseline_digest"]
        assert after["policy_binding"]["revision"] == receipt["revision"]
        assert after["policy_binding"]["approval_id"] == receipt["approval_id"]
        report = post("/assess", receipt["profile"])
        assert report["policy_binding"]["revision"] == receipt["revision"]
        assert report["policy_binding"]["approval_id"] == receipt["approval_id"]
        assert report["execution_summary"]["verified_live_reads"] == 0
        assert report["execution_summary"]["connector_attempts"] == 0
        assert report["adaptive"]["failed"] == 0 and not report["simulation_stopped_early"]
        assert report["evidence_digest"]
        read.assert_not_called()
        branch.assert_not_called()

    assert a.get("/assessment/latest").json()["run_id"] == report["run_id"]
    assert len(api.demo_store.global_posts) == 6 <= MAX_SESSION_POSTS
    assert len(api.demo_store.global_heavy) == 3 <= MAX_SESSION_HEAVY
    assert b.get("/policy/active").json()["revision"] == 1
    assert b.get("/events").json() == []
    assert not path.exists() and not g.audit.path.exists()
