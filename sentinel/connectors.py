"""Bounded access to a Sprites Custom API connector, without local credentials."""
import json
import os
import re
import urllib.error
import urllib.request

REPO = "Nikolay-Machev/Sentinel"
GATEWAY_PATTERN = r"http://sprite\.internal/v1/gateway/custom_api/[A-Za-z0-9_-]+"
MAX_RESPONSE = 128 * 1024


class GitHubConnectorError(Exception):
    """The configured connector could not safely complete the operation."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_repository() -> dict:
    # Only deployment configuration can select the connector; caller inputs
    # never become URLs, HTTP methods, headers, or credentials.
    base = os.environ.get("SENTINEL_GITHUB_GATEWAY_URL", "").rstrip("/")
    if not re.fullmatch(GATEWAY_PATTERN, base):
        raise GitHubConnectorError("Connector missing or invalid.")
    request = urllib.request.Request(
        f"{base}/repos/{REPO}",
        method="GET",
        headers={
            "User-Agent": "Sentinel-Hackmas/0.2",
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
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise GitHubConnectorError("Connector request failed.") from exc
    if (
        not isinstance(data, dict)
        or data.get("full_name") != REPO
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
