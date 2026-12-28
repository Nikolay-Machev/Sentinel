# Sentinel 🛡️

**Sentinel is an experimental security gateway for autonomous AI agents.** It checks structured tool calls against explicit security policies before executing approved actions, blocks unapproved operations, and logs decisions.

Built as a small Hackmas prototype toward an AI Agent Security Control Plane.

## What works today

- **Default-deny enforcement:** ordered YAML policies, allow/block decisions, and a hard-deny rule for sensitive operations.
- **Execution gating:** only approved operations reach the allowlisted tool adapters.
- **Audit trail:** every decision is written to local JSONL.
- **Live demo:** web interface showing a permitted read, an exfiltration attempt, and privilege escalation.
- **Live GitHub connector:** a policy-approved read of public Sentinel repository metadata through the Sprites gateway.
- **Automated tests:** security decisions, fail-closed behaviour, and API validation.

> **Scope and limitations:** This is a single-process educational prototype using synthetic examples plus one optional live GitHub metadata read. The demo's tool calls are supplied through an API, not autonomously generated yet. No LLM analysis, identity verification, sandbox isolation, durable external audit store, or GitHub write operations are implemented. Do not expose this unauthenticated API or use it as an enterprise security boundary.

## Quick start

Requires **Python 3.12+**.

```bash
git clone https://github.com/Nikolay-Machev/Sentinel.git
cd Sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
uvicorn sentinel.api:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** for the demo or **http://127.0.0.1:8000/docs** for the API explorer.

### Example request

```bash
curl -s http://127.0.0.1:8000/evaluate \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"research-bot","task":"Summarize research","action":"read_document","resource":"docs/research-notes"}'
```

The gateway returns `allow` and synthetic document content. Change `action` to `export_data` to see a `block` response. Recent events are available at `GET /events`.

## Fly.io Sprites connector

Create a Custom API connector for `https://api.github.com` with a fine-grained, read-only GitHub token, and grant access only to the intended Sprite. The gateway attaches authentication; never put your GitHub token in the application or repository.

Discover the connector from the Sprite (or use the dashboard's API Usage snippet) and set `SENTINEL_GITHUB_GATEWAY_URL` to its gateway base URL, of the form `http://sprite.internal/v1/gateway/custom_api/CONNECTOR_ID`. Then start the app privately. Select **Live GitHub read** in the demo. It reads only the public `Nikolay-Machev/Sentinel` repository's metadata and blocks if the connector is unavailable. The URL is deployment configuration and must not be supplied by an API caller.

The other demo scenarios continue to work locally without a connector.

## Architecture

```text
Agent tool-call request
        |
        v
Structured request validation
        |
        v
Deterministic YAML policy engine
        |
        +-- BLOCK -> no execution -> audit
        |
        +-- ALLOW -> trusted, allowlisted tool adapter -> audit
        |
        +-- REVIEW -> no execution -> audit
```

**Security invariant:** an agent's text cannot change the policy file or cause a rejected call to execute. The policy engine's decision is enforced in the gateway, not returned as advice.

## Future Hackmas milestones

1. Run the application on a **Fly.io Sprite** and publish a demo URL.
2. Verify the live Sprites connector integration through the deployed application.
3. Add a constrained operational agent that proposes tool calls through Sentinel.
4. Add optional context-aware security analysis that **cannot override hard denials**.
5. Improve dashboard and incident reporting.

## Security notes

The Python .gitignore protects local environment files; never publish credentials. The synthetic examples are intentionally harmless. The current `/evaluate` and `/events` endpoints have no authentication and should be kept on localhost until access control is added.

## Status

**Phase 2:** policy engine + gateway + audit + demo + bounded GitHub connector adapter. The deployed application, autonomous agent workflow and safe public demo still need verification.
