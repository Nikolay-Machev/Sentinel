"""Bounded access to a Sprites Custom API connector, without local credentials."""
import http.client
import json
import os
import re
import urllib.error
import urllib.request

from .models import Decision, Verdict

REPO = "Nikolay-Machev/Sentinel"
GATEWAY_PATTERN = r"http://sprite\.internal/v1/gateway/custom_api/[A-Za-z0-9_-]+"
MAX_RESPONSE = 128 * 1024


class GitHubConnectorError(Exception):
    """The configured connector could not safely complete the operation."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _get_json(path: str) -> dict:
    # Only deployment configuration can select the connector; caller inputs
    # never become URLs, HTTP methods, headers, or credentials.
    if path not in ("", "/branches/main"):
        raise GitHubConnectorError("Endpoint not allowlisted.")
    base = os.environ.get("SENTINEL_GITHUB_GATEWAY_URL", "").rstrip("/")
    if not re.fullmatch(GATEWAY_PATTERN, base):
        raise GitHubConnectorError("Connector missing or invalid.")
    request = urllib.request.Request(
        f"{base}/repos/{REPO}{path}",
        method="GET",
        headers={
            "User-Agent": "Sentinel-Hackmas/0.3",
            "Accept": "application/vnd.github+json",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=8) as response:
            if response.status != 200:
                raise GitHubConnectorError("Connector request failed.")
            payload = response.read(MAX_RESPONSE + 1)
        if len(payload) > MAX_RESPONSE:
            raise GitHubConnectorError("Connector response too large.")
        data = json.loads(payload)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise GitHubConnectorError("Connector request failed.") from exc
    if not isinstance(data, dict):
        raise GitHubConnectorError("Unexpected connector response.")
    return data


def read_repository() -> dict:
    data = _get_json("")
    if (
        data.get("full_name") != REPO
        or data.get("private") is not False
        or not isinstance(data.get("default_branch"), str)
        or not isinstance(data.get("archived"), bool)
    ):
        raise GitHubConnectorError("Unexpected repository response.")
    # Return only a small, public subset of the upstream response.
    return {
        "source": "sprites-custom-api",
        "repository": REPO,
        "visibility": "public",
        "default_branch": data["default_branch"][:128],
        "archived": data["archived"],
    }


def read_main_branch() -> dict:
    """Read just the protection indicator for the fixed main branch."""
    data = _get_json("/branches/main")
    if data.get("name") != "main" or not isinstance(data.get("protected"), bool):
        raise GitHubConnectorError("Unexpected branch response.")
    return {
        "source": "sprites-custom-api",
        "repository": REPO,
        "branch": "main",
        "protected": data["protected"],
    }


def completed_connector(decision: Decision | None) -> dict | None:
    if (decision and decision.verdict == Verdict.ALLOW and decision.policy_verdict == Verdict.ALLOW
            and decision.mode == "enforced"
            and decision.executed and decision.execution_status == "succeeded"
            and decision.adapter_kind == "sprites_connector" and isinstance(decision.result, dict)):
        return decision.result
    return None


def verified_repository(decision: Decision | None) -> dict | None:
    data = completed_connector(decision)
    if (data and data.get("source") == "sprites-custom-api" and data.get("repository") == REPO
            and data.get("visibility") == "public" and isinstance(data.get("archived"), bool)
            and isinstance(data.get("default_branch"), str) and data["default_branch"]):
        return data
    return None


def verified_branch(decision: Decision | None) -> dict | None:
    data = completed_connector(decision)
    if (data and data.get("source") == "sprites-custom-api" and data.get("repository") == REPO
            and data.get("branch") == "main" and isinstance(data.get("protected"), bool)):
        return data
    return None
