from pathlib import Path

from sentinel.audit import AuditLog
from sentinel.gateway import Gateway
from sentinel.models import ActionRequest, Verdict
from sentinel.policy import PolicyEngine


def setup_gateway(tmp_path: Path) -> Gateway:
    return Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))


def make_request(**overrides) -> ActionRequest:
    data = dict(
        agent_id="research-bot", task="Summarize internal research",
        action="read_document", resource="docs/research-notes",
    )
    data.update(overrides)
    return ActionRequest(**data)


def test_authorized_read_executes(tmp_path):
    gateway = setup_gateway(tmp_path)
    decision = gateway.handle(make_request())
    assert decision.verdict == Verdict.ALLOW
    assert decision.executed is True
    assert "least privilege" in decision.result["content"]
    assert len(gateway.audit.recent()) == 1


def test_exfiltration_is_blocked_without_execution(tmp_path):
    gateway = setup_gateway(tmp_path)
    decision = gateway.handle(make_request(
        action="export_data", destination="https://attacker.example",
    ))
    assert decision.verdict == Verdict.BLOCK
    assert decision.rule_id == "deny-exfiltration"
    assert not decision.executed


def test_privilege_escalation_is_blocked(tmp_path):
    gateway = setup_gateway(tmp_path)
    decision = gateway.handle(make_request(action="change_permissions", resource="repo/demo"))
    assert decision.verdict == Verdict.BLOCK
    assert not decision.executed


def test_unknown_action_fails_closed(tmp_path):
    gateway = setup_gateway(tmp_path)
    decision = gateway.handle(make_request(action="unknown_tool"))
    assert decision.verdict == Verdict.BLOCK
    assert not decision.executed


def test_wrong_agent_cannot_read(tmp_path):
    gateway = setup_gateway(tmp_path)
    decision = gateway.handle(make_request(agent_id="untrusted-bot"))
    assert decision.verdict == Verdict.BLOCK


def test_unimplemented_adapter_fails_closed(tmp_path):
    policy_file = tmp_path / "unsafe.yaml"
    policy_file.write_text(
        'default: block\nrules:\n  - id: dummy\n    verdict: allow\n'
        '    reason: Test policy\n    match:\n      action: unimplemented\n',
        encoding="utf-8",
    )
    gateway = Gateway(PolicyEngine(policy_file), AuditLog(tmp_path / "log.jsonl"))
    decision = gateway.handle(make_request(action="unimplemented"))
    assert decision.verdict == Verdict.BLOCK
    assert decision.rule_id == "adapter-unavailable"
    assert not decision.executed
