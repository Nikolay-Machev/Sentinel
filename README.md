# Sentinel 🛡️

**Sentinel is an experimental security gateway for autonomous AI agents.** It checks structured tool calls against explicit security policies before executing approved actions, blocks unapproved operations, and logs decisions.

Built as a small Hackmas prototype toward an AI Agent Security Control Plane.

## What works today

- **Default-deny enforcement:** ordered YAML policies, allow/block decisions, and a hard-deny rule for sensitive operations.
- **Execution gating:** only approved operations reach the allowlisted tool adapters.
- **Audit trail:** every decision is written to local JSONL.
- **Live demo:** web interface showing a permitted read, an exfiltration attempt, and privilege escalation.
- **Automated tests:** security decisions, fail-closed behaviour, and API validation.

> **Scope and limitations:** This is a single-process educational prototype using synthetic data. The demo's tool calls are supplied through an API, not autonomously generated yet. No LLM analysis, Sprites connector, identity verification, sandbox isolation, durable external audit store, or live GitHub operations are implemented. Do not expose this unauthenticated API or use it as an enterprise security boundary.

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
2. Integrate **at least one real Sprites connector** in a bounded, testable flow; connector integration is mandatory for the hackathon.
3. Add a constrained operational agent that proposes tool calls through Sentinel.
4. Add optional context-aware security analysis that **cannot override hard denials**.
5. Improve dashboard and incident reporting.

## Security notes

The Python .gitignore protects local environment files; never publish credentials. The synthetic examples are intentionally harmless. The current `/evaluate` and `/events` endpoints have no authentication and should be kept on localhost until access control is added.

## Status

**Phase 1:** policy engine + gateway + audit + demo. This is an MVP foundation, **not yet a qualifying Hackmas submission** because the Sprite deployment and connector integration remain to be completed.
