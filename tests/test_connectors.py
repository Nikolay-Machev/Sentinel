import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from sentinel.audit import AuditLog
from sentinel.connectors import GitHubConnectorError, read_repository
from sentinel.gateway import Gateway
from sentinel.models import ActionRequest, Verdict
from sentinel.policy import PolicyEngine

BASE = "http://sprite.internal/v1/gateway/custom_api/example"
REPO = {"full_name": "Nikolay-Machev/Sentinel", "private": False,
        "default_branch": "main", "archived": False, "secret": "not returned"}


class ConnectorTests(unittest.TestCase):
    def test_fixed_get_and_response_allowlist(self):
        with patch.dict(os.environ, {"SENTINEL_GITHUB_GATEWAY_URL": BASE}):
            with patch("sentinel.connectors.urllib.request.build_opener") as build:
                response = MagicMock()
                response.status = 200
                response.read.return_value = json.dumps(REPO).encode()
                build.return_value.open.return_value.__enter__.return_value = response
                result = read_repository()
                call = build.return_value.open.call_args
                request = call.args[0]
                self.assertEqual(request.full_url, BASE + "/repos/Nikolay-Machev/Sentinel")
                self.assertEqual(request.get_method(), "GET")
                self.assertIsNone(request.get_header("Authorization"))
                self.assertEqual(result["source"], "sprites-custom-api")
                self.assertNotIn("secret", result)

    def test_no_connector_and_external_url_fail_closed(self):
        for value in ("", "https://api.github.com", BASE + "/../other"):
            with patch.dict(os.environ, {"SENTINEL_GITHUB_GATEWAY_URL": value}):
                with self.assertRaises(GitHubConnectorError):
                    read_repository()

    def test_policy_gate_blocks_wrong_repository_and_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            gateway = Gateway(PolicyEngine(), AuditLog(Path(directory) / "audit.jsonl"))
            base = dict(agent_id="research-bot", task="Inspect repository",
                        action="read_repository", resource="repo/sentinel")
            with patch("sentinel.tools.read_repository", return_value={"source": "test"}) as tool:
                for changes in ({"resource": "repo/other"}, {"agent_id": "unknown"},
                                {"destination": "https://example.com"}):
                    decision = gateway.handle(ActionRequest(**(base | changes)))
                    self.assertEqual(decision.verdict, Verdict.BLOCK)
                    self.assertFalse(decision.executed)
                tool.assert_not_called()
                self.assertTrue(gateway.handle(ActionRequest(**base)).executed)
                tool.assert_called_once_with()

    def test_connector_failure_audited(self):
        with tempfile.TemporaryDirectory() as directory:
            gateway = Gateway(PolicyEngine(), AuditLog(Path(directory) / "audit.jsonl"))
            with patch("sentinel.tools.read_repository", side_effect=GitHubConnectorError()):
                decision = gateway.handle(ActionRequest(agent_id="research-bot",
                    task="Inspect", action="read_repository", resource="repo/sentinel"))
            self.assertEqual(decision.verdict, Verdict.BLOCK)
            self.assertEqual(decision.rule_id, "connector-unavailable")
            self.assertFalse(decision.executed)
            self.assertEqual(len(gateway.audit.recent()), 1)


if __name__ == "__main__":
    unittest.main()
