# Sentinel

**A security control plane prototype for autonomous AI agents.**

[![Tests](https://github.com/Nikolay-Machev/Sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/Nikolay-Machev/Sentinel/actions/workflows/tests.yml)
`v0.12 · Hackmas MVP` · Python · Fly.io Sprites

AI agents can act on repositories, internal documents and external services. Prompt instructions alone do not enforce which actions they may take. Sentinel places a deterministic policy gateway between a requesting agent and its tools, so a proposed action is authorized, blocked or flagged for review **before** an adapter can execute it.

Built for Fly.io Hackmas as a working proof of concept for centrally managed AI agent security.

![Sentinel guided walkthrough, including historical connector evidence and a synthetic policy change](docs/images/guided-demo.gif)

*Captured from the live public demo on December 31 (revision f16a739), including its operator-exported snapshot and an isolated guided walkthrough. Visitor actions are synthetic, not live GitHub reads.*

**[Try the public interactive demo on Fly.io Sprites →](https://http--sentinel-gateway--default--nikolay-machev.sprites.app)** · No account required. Public visitors run synthetic checks; the connector evidence is a historical snapshot.

## How it works

```mermaid
flowchart LR
    A["Agent tool request"] --> G["Sentinel gateway"]
    P["Trusted policy + read-only ceiling"] --> G
    C["Profile + agent restrictions"] --> G
    G --> V{"Verdict"}
    V -->|Allow| T["Allowlisted tool adapter"]
    V -->|Block or Review| N["No execution"]
    T --> E["Decision evidence"]
    N --> E
    E --> D["Security dashboard"]
```

The gateway enforces the verdict for calls routed through it. An on-demand assessment agent also checks repository posture, analyzes policy rules, generates synthetic verification probes, and recommends carefully scoped changes. Policy editors can preview impact, verify remediation, and restore earlier configurations.

| Capability | What Sentinel demonstrates |
| --- | --- |
| Operator access | Private-mode token authentication, expiring browser sessions and same-origin mutation checks |
| Runtime enforcement | Default-deny YAML policy, a fixed read-only delegation ceiling and gated execution |
| Agent inventory | Declared identities, suspension and exact resource restrictions; verified permission matrix |
| Autonomous assessment | Live GitHub posture reads, deterministic planning and adaptive synthetic probes |
| Policy customization | Ordered rules, verification settings, custom expectations and reusable profiles |
| Policy approval | Server-owned revisions, single-use review, risk confirmation, and independent re-verification before activation |
| Evidence provenance | Separate policy authorization, gateway verdict and execution outcome; revision-bound assessments and checksummed evidence |
| Change management | Impact comparisons, verified remediation proposals and explicit approval to apply |
| Policy history | Version comparisons and freshly verified rollback as a new version |
| Evidence and audit | Decision explanations, assessment reports and downloadable structured evidence |
| Sprites integration | Read-only GitHub Custom API connector; isolated public demonstration mode |

## How we used Fly.io Sprites

Sprites is both Sentinel's execution environment and the credential-mediated integration layer for its security assessments. We used one Sprite for the Hackmas prototype rather than provisioning a separate application server or database.

| Sprites capability | How Sentinel uses it |
| --- | --- |
| **Sprite runtime** | Runs the FastAPI gateway, security assessment agent and dashboard as a single HTTP service. The Sprite filesystem also holds private audit events and the latest assessment report. |
| **Custom API connector (GitHub)** | Routes authorized reads to the GitHub REST API through the Sprites gateway using a fine-grained, read-only token scoped to the Sentinel repository. The application never needs the GitHub token itself. |
| **Connector access controls** | Grants the connector to the intended Sprite using its name prefix and project label, rather than enabling access for every Sprite. Sentinel additionally checks agent identity claims, action and resource against its own policy before dispatch. |
| **Sprite HTTP endpoint** | Supports a separate restricted public-demo configuration. Visitors can try the policy editor and synthetic checks without executing real connector calls or accessing private audit data. |
| **On-demand operation** | Runs assessments when requested, with bounded connector reads and no scheduled polling or paid model inference. The Sprite can be suspended when not needed; hosting remains metered. |

```mermaid
flowchart LR
    subgraph S["Fly.io Sprite — private operator mode"]
        A["Sentinel assessor"] --> P["Policy gateway"]
        P -->|Approved read only| C["Connector adapter"]
    end
    C --> G["Sprites Custom API gateway"]
    G -->|Scoped authentication| H["GitHub REST API"]
    H -->|Repository and branch metadata| G
    P --> E["Assessment evidence"]
```

The assessor first requests public repository metadata, then conditionally checks the default branch protection indicator for `main`. The fixed adapter only accepts these two read endpoints; caller input cannot select a different repository, HTTP method, destination or credential. Both reads were executed through the connector in the verified private v0.12 assessment.

This integration is central to the demo: **Sprites mediates credential access, while Sentinel mediates what an agent is allowed to request.** The public demonstration shows a sanitized, timestamped historical snapshot of the operator’s connector run and uses the same policy engine for non-executing verification probes. See [Fly.io Sprites deployment](docs/deployment.md) and the [connector implementation](sentinel/connectors.py) for reproduction details.

## Try the demo

**Guided walkthrough (about two minutes):**

1. In the public sandbox, open **Guided demo** and compare an authorized synthetic document read with a prohibited data-export proposal. Inspect the actual verdict, rule and execution outcome.
2. Stage the narrow research-notes restriction. Review the server-generated impact summary and listed risks in the guided demo, explicitly accept them, and apply the exact reviewed draft. Retest the same request; inspect the full comparison in Configuration if desired.
3. Run the autonomous assessment and inspect the current policy's adaptive probes, execution evidence and audit decisions. The public report explicitly skips live connector reads; the genuine historical Sprites connector snapshot is on Overview.

The public dashboard opens on the guided demo. Session capacity is allocated on the first action, not on passive page views. The guided path starts from the Balanced default in a fresh visitor session and requires six POST requests (three heavier operations), within the normal session budget. For the longer walkthrough with agent inventory, remediation and rollback, see the [demo guide](docs/demo.md). For recording and submission preparation see the [submission checklist](docs/submission.md).

**Hosted demo:** [Launch Sentinel on Fly.io Sprites](https://http--sentinel-gateway--default--nikolay-machev.sprites.app). The demo runs in restricted public mode, with synthetic visitor assessments and a verified historical connector snapshot. The Sprite wakes on demand and may become unavailable if its hosting allowance or trial expires. The local demo below needs no external credentials; generate a local operator token.

## Quick start

Requires Python 3.12+. Node.js 22+ is optional for the browser journal tests.

```bash
git clone https://github.com/Nikolay-Machev/Sentinel.git
cd Sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
export SENTINEL_PUBLIC_DEMO=0
export SENTINEL_PRIVATE_ORIGIN=http://127.0.0.1:8000
export SENTINEL_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn sentinel.api:app --host 127.0.0.1 --port 8000 --workers 1 --no-proxy-headers
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Sign in with the generated operator token (retrieve it from your own secure shell/session, not a shared log). No external connector, API key, database or paid model is required for local simulations. Without the connector, live checks report partial coverage.

A private local API example:

```bash
curl -s http://127.0.0.1:8000/evaluate \
  -H "Authorization: Bearer $SENTINEL_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"research-bot","task":"Summarize research","action":"read_document","resource":"docs/research-notes"}'
```

The allowed request returns synthetic document content. Change the action to `export_data` to observe a blocked request. The authenticated OpenAPI schema is available at `/openapi.json`; the external-script-based interactive API explorer is disabled. For remote private access, configure a trusted HTTPS ingress as described in the [deployment guide](docs/deployment.md).

## Verification

```bash
python -m pytest -q
node --test tests/test_*.cjs
```

Both suites run in [GitHub Actions](https://github.com/Nikolay-Machev/Sentinel/actions/workflows/tests.yml).

The last verified public deployment, revision [`2d2c391`](https://github.com/Nikolay-Machev/Sentinel/commit/2d2c391e2b320ab49e7481909906ef75c69d53e6), runs on the existing Sprite and was verified on December 31, 2026 (Pacific time). All three dashboard assets load with cache version `0.12.5`.

| Validation | Result |
| --- | --- |
| GitHub Actions | [Merged revision test workflow passed](https://github.com/Nikolay-Machev/Sentinel/actions/runs/53046879403) |
| Historical private Sprite assessment (`f16a739`, December 31) | 15 pass, 0 review, 0 fail; two verified read-only connector actions, zero connector failures |
| Public sandbox integration checks | Independent sessions, blocked private endpoints, no remote dispatch; regression tests passed |
| Guided browser walkthrough | Allow → Block verified after explicit approval of a single-resource restriction (revision 2); all 18 prohibited impact probes blocked |
| Post-change public assessment | 13 core passed, 2 remote checks skipped, 0 failed; 12 adaptive probes, 0 failed; 0 verified live reads |

The December 31 private assessment verified that GitHub reported the default branch as protected. Both connector reads succeeded. The sanitized, checksum-checked snapshot from that earlier private assessment was preserved when deploying `2d2c391`. These historical results are not a live feed or a guarantee of complete security. Public visitors work with synthetic inputs and a sanitized, timestamped snapshot of the private connector assessment.

## Documentation

- [Architecture and trust boundaries](docs/architecture.md) — enforcement, assessment, policy lifecycle and modules.
- [Policy and assessment guide](docs/policy-guide.md) — detailed controls, API endpoints, limits and verification semantics.
- [Demo walkthrough](docs/demo.md) — reproduce the key workflows.
- [Fly.io Sprites deployment](docs/deployment.md) — connector setup, private verification and public sandbox.
- [Security policy](SECURITY.md) — supported scope, credential handling and reporting.
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## Scope and direction

Sentinel is a **single-process, rule-based prototype**, not a production authorization platform. Private mode authenticates a single deployment operator; the registry still uses caller-declared workload identities, active policies are server-owned and require revision-bound independent approval, but policy history is browser-local and not tamper-evident. New report, audit and snapshot checksums detect record corruption, not authorship, deletion, ordering or deliberate rehashing by a writer. Review is a non-executing verdict, not an approval queue. There are no GitHub write operations, arbitrary repository scans, scheduled polling or LLM calls. The public sandbox never executes remote connector actions. Only calls routed through the gateway are subject to its policy.

The broader project is a distributed enforcement layer with a central, authenticated control plane: trusted workload identities, authoritative policy distribution, scoped tool credentials, and centralized audit evidence. See [the architecture and roadmap](docs/architecture.md#roadmap) for what is implemented versus planned.

Hosting is metered; no paid inference is used, but a public Sprite is not necessarily free to operate indefinitely.

## License

Copyright © 2026 Nikolay Machev. Sentinel is licensed under the [Apache License, Version 2.0](LICENSE) (SPDX: `Apache-2.0`). Third-party dependencies retain their respective licenses.
