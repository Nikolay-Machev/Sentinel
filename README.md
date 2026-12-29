# Sentinel 🛡️

**Sentinel is an experimental security gateway for autonomous AI agents.** It checks structured tool calls against explicit security policies before executing approved actions, blocks unapproved operations, and logs decisions.

Built as a small Hackmas prototype toward an AI Agent Security Control Plane.

## What works today

- **Default-deny enforcement:** ordered YAML policies, allow/block decisions, and a hard-deny rule for sensitive operations.
- **Execution gating:** only approved operations reach the allowlisted tool adapters.
- **Audit trail:** private decisions are written to local JSONL; public-demo decisions are retained only in bounded visitor sessions.
- **Security dashboard:** overview of actual recorded decisions, assessment results and findings, fixed and custom policy scenarios, searchable audit events, and downloadable assessment evidence.
- **Customizable security profiles:** choose live verification and finding severity, set fallback permissions, author prioritized rules and custom verification suites, and save/import/export named profiles.
- **Live GitHub connector:** a policy-approved read of public Sentinel repository metadata through the Sprites gateway.
- **Autonomous assessment:** an on-demand rule-based planner inspects live repository metadata, conditionally checks the public main branch protection indicator, previews policy proposals, and produces a report with evidence and recommendations.
- **Adaptive policy verification:** analyzes the active profile over all six trusted grant tuples, identifies unreachable, shadowed, overlapping and redundant rules, generates policy-specific probes, and selects new follow-ups after a mismatch.
- **Agent registry and permissions matrix:** manage up to eight declared identities, suspend/resume trusted demo agents, restrict exact read grants, inspect effective verdicts and filter audit activity by agent. Registration alone grants no authority.
- **Policy impact preview:** compare the active and proposed profiles against the same trusted grants, synthetic boundary proposals, and verification expectations before applying a change.
- **Verified remediation planner:** propose exact rule cleanups and narrowly scoped permission restrictions, compare each independently, hold unsafe candidates, and stage only reviewed fixes for a fresh impact preview.
- **Policy history and verified rollback:** keep 20 applied snapshots with version lineage, compare any retained pair, and restore a complete earlier policy as a new version after fresh verification and explicit confirmation.
- **Public Hackmas sandbox:** isolated visitor simulations and a sanitized snapshot of an actual private connector assessment.
- **Automated tests:** security decisions, fail-closed behaviour, API validation, session isolation and public request limits.

> **Scope and limitations:** This is a single-process educational prototype using synthetic policy probes and optional live GitHub reads. The assessment is rule-based, not an LLM, and runs only when requested. Registry records are profile-scoped declared identities, not authentication credentials. No authenticated agent identities, organization-wide policy store, OS-level agent sandbox, durable external audit store, or GitHub write operations are implemented. Keep the private API private; the explicit public-demo mode is a limited demonstration, not an enterprise security boundary.

## Quick start

Requires **Python 3.12+**.

```bash
git clone https://github.com/Nikolay-Machev/Sentinel.git
cd Sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
# Optional: test the browser journal with Node.js 22+ (no dependencies)
node --test tests/test_versions.cjs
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

Discover the connector from the Sprite (or use the dashboard's API Usage snippet) and set `SENTINEL_GITHUB_GATEWAY_URL` to its gateway base URL, of the form `http://sprite.internal/v1/gateway/custom_api/CONNECTOR_ID`. Then start the app privately. Open **Policy lab** and evaluate **Live GitHub read**. It reads only the public `Nikolay-Machev/Sentinel` repository's metadata and blocks if the connector is unavailable. The URL is deployment configuration and must not be supplied by an API caller.

The other demo scenarios continue to work locally without a connector.

## Run the autonomous assessment

Choose **Run assessment** in the dashboard or invoke:

```bash
curl -s -X POST http://127.0.0.1:8000/assess
```

The agent verifies repository metadata, then checks the protection indicator for `main` only if live metadata confirms that branch is the default and the repository is not archived. Missing evidence is reported as unavailable or skipped, never substituted with fake data. Next it previews thirteen fixed policy probes, including all five configurable read permissions, prohibited export, privilege escalation, and attempts to exceed the assessor's own scope. A profile may extend the suite with up to ten custom expectations.

Every preview is explicitly marked as a simulation and never reaches a tool adapter, even if the policy is misconfigured. Each decision has a matching audit event and a run identifier in its context. The structured report contains check outcomes and recommendations rather than a numerical risk score. GitHub's protection indicator alone cannot establish that all security controls are configured.

The core assessment counts continue to describe live, mandatory and user-written checks. A separate adaptive report records generated probes, expected versus observed decisions, rule analysis, findings and bounded follow-ups.

The latest completed report is saved atomically alongside the audit file as `latest-assessment.json`, restored through `GET /assessment/latest`, and downloadable from the assessment view. Existing audit history is retained. The dashboard never polls automatically; it refreshes on page load, manual refresh, or after an action.

Assessments run on demand, one at a time per application process, with at most two live read actions. No paid LLM API, scheduled polling, write permissions, or arbitrary target selection are required. Local runs without a connector return partial coverage.

## Adaptive security assessment

The assessment agent now performs a second, deterministic policy-analysis pass. It derives expected decisions independently of the gateway's evaluator using the published finite read-only permission ceiling, ordered exact/prefix predicates, fallback permissions, and agent suspension/resource restrictions. It never uses the observed decision as the expected answer.

1. **Analyze:** enumerate the six trusted grant tuples, then compute each rule's matching and priority-winning grants, including where agent controls restrict those rules. Detect unreachable rules, full or partial shadowing, different-verdict overlaps and counterfactual redundancy (removing a rule without changing any current permitted verdict).
2. **Plan:** prioritize a witness for every trusted grant, denial probes for registered-only identities, rule-specific scope-boundary probes, and additional single-field neighbors. Wildcards and external destinations are tested only as synthetic proposals.
3. **Verify:** run the selected probes through the same gateway's non-executing preview path. Audit the exact request and expected/observed decisions.
4. **Adapt:** if a verdict differs from the independent expected result, generate a distinct neighboring follow-up to help localize the discrepancy. Stop adaptive work if a preview incorrectly reports execution or a non-simulation mode.
5. **Recommend:** report rule precedence or scope issues with evidence and proposed review actions. No policy is automatically modified, no permissions are expanded, and no remote calls are triggered.

Up to **24** adaptive probes can run per assessment: at most 20 initial probes and four outcome-driven follow-ups. Rule coverage is exact for the finite trusted grant set; neighboring probes are sampled, **not exhaustive security proof**. The report identifies candidates omitted by the budget and does not count the adaptive outcomes as core checks. Including 13 mandatory, ten optional custom probes and two potential live reads, a complete assessment still fits within the 50-event public-session audit history.

To see the planner respond to a changed profile, load **Policy review example** in Configuration, preview its impact, apply it, then Run assessment. The example intentionally contains a conflicting shadowed rule, an unreachable requested permission, and a redundant rule. Review the rule reachability table and generated evidence in Assessment. Try changing the rule order or narrowing a predicate, preview, apply, and re-run. Review findings do not imply a forbidden call was executed: the separate probe outcome indicates whether the evaluator honored its expected decision.

The assessment is rule-based, not a model-driven vulnerability scanner. It works entirely with the current structured policy, does not scan arbitrary systems, and requires no additional connector credentials or paid inference.

## Configure verification and decisions

Open **Configuration** in the dashboard. Enable or disable live repository and branch checks; choose whether missing branch protection or an archived repository is a review finding or a failed check. Branch verification depends on repository verification. Disabled checks are clearly skipped with partial coverage rather than passed. The synthetic safety probes always run.

Set the fallback verdict for each of the five existing read permissions: synthetic document access, synthetic issue listing, the research bot's GitHub read, and the assessor's repository and branch reads. **Review** and **Block** never execute a tool. The fixed read-only ceiling and base policy are evaluated before profile restrictions: profiles cannot broaden existing grants, change the trusted YAML, approve an unknown identity or resource, or add write/export operations.

### Custom rules and policy priority

Create up to ten named rules with agent, action and resource predicates. Predicate matching is exact or a single trailing `*` prefix wildcard (including `*` for any value). The first matching custom rule takes priority over the fallback permission; move rules up or down to control precedence. A custom Allow can select an otherwise restricted read **only if** the trusted baseline and independent read-only ceiling already permit the exact identity, action and resource with no external destination. No user-defined rule can grant a new capability or bypass agent suspension or an exact resource restriction. Review and Block still never execute.

Add up to ten custom verification tests to the profile, each with an independently specified expected verdict. They are run alongside all thirteen mandatory simulations; an expectation mismatch fails the check, even when the policy correctly denies an unsafe proposal. Custom probes always run through the preview path and cannot call an adapter.

### Reusable profiles

Choose the Balanced, Strict review, Simulation only, or Policy review example preset as a starting point. Name and apply a profile to store it in the local library (up to eight named configurations). Export the active profile as JSON, or import a JSON file to the editor. Loading/importing never applies a policy automatically. The server validates drafts without executing or auditing a tool call, and settings are validated again on every use.

**Preview impact** must successfully compare the exact draft with the current profile before **Apply configuration** becomes available. Any subsequent edit invalidates the comparison. Loading defaults also edits only the draft. Applying writes the profile and version history together into a browser-local journal and sends the active snapshot with dashboard assessments and fixed scenarios. It is not an authenticated organization-wide policy editor. Another browser cannot change your saved profile, and direct legacy `/evaluate` requests use the server default. Every configured decision includes the rule, baseline rule, profile identifier, and configuration snapshot in the audit log; reports identify their own profile even if the current settings differ.

In **Policy lab**, a custom verification probe lets you modify agent ID, action, resource, destination, and expected verdict. It is always a non-executing simulation, even if its result is Allow. Use synthetic input only. In private mode the request is logged to disk; in public mode it is temporarily retained in the visitor's session.

API: `GET /policy/default` returns the defaults, `POST /policy/validate` validates and normalizes a draft without execution, `POST /policy/impact` accepts `{"current": <profile>, "proposed": <profile>}` for an audit-free simulated comparison, `POST /assess` accepts a profile (or uses defaults), `POST /policy/evaluate` accepts a fixed scenario and profile, and `POST /policy/preview` accepts the custom probe and returns the decision and whether it met the requested expectation.

## Agents and permissions

Open **Agents** to inspect the current profile's agent inventory and a draft permission matrix. Two built-in agent IDs have code-owned delegations:

| Agent | Trusted demo resources |
|---|---|
| `research-bot` | Two synthetic documents, synthetic issue list, public Sentinel repository metadata |
| `sentinel-assessor` | Public Sentinel repository metadata and the protection indicator for `main` |

Register up to six more identities with an ID, display name, team and purpose (eight total). These are **registered only** and have zero trusted grants. IDs are unique, lowercase identifiers; built-in IDs cannot be removed, and an existing ID is immutable in the editor. Registration is not identity verification. Removing a custom registration affects only the draft.

The matrix contains one cell per registered agent and each of the five fixed action/resource targets. Six agent/target tuples can be delegated; every other cell is denied. For a delegated cell choose Inherit, Require review or Force block. Inherit uses the existing ordered rules and fallback. Review can reduce Allow to Review but cannot weaken Block. Force block denies the grant. Suspension blocks every delegated grant, including those affected by custom Allow rules; resuming an agent restores the applicable restrictions. An assessment also verifies registered-only identities cannot acquire authority.

Use **Verify draft matrix** to evaluate up to 40 exact cells through the real policy engine and independent oracle without executing or auditing anything. It shows rule evidence and supports JSON export. Before that, the matrix is explicitly labeled a client-side draft estimate. **Review policy impact** opens the comparison for the complete draft, including agent-record changes and per-agent verdict transitions. Only applying the reviewed profile changes the profile used by subsequent dashboard decisions. The audit table can filter exact agent IDs; registry activity counts refer to the latest 50 retained events, not a lifetime measure.

API: `POST /agents/matrix` accepts a validated profile and returns the exact matrix, effective verdicts, restriction evidence, independently expected verdicts, and summary counts. Old profiles that omit `agents` get the two default records. Profiles with the unchanged default registry preserve legacy identifiers. Named profiles and imported JSON include the registry; preset loads can replace the draft registry and must be reviewed before applying.

**Trust boundary:** profiles, including registry edits, are browser-local and request-scoped. The legacy private `/evaluate` route still uses the server's default policy; a browser draft is not a globally enforced operator policy. Agent IDs are caller-declared, not verified credentials. A production control plane would need authenticated workload identities, authenticated administrator changes, durable organization-owned policy state and enforcement using that trusted state rather than caller-supplied profiles. The demo never delegates writes or new live capabilities to a registered identity.

## Preview policy impact before applying

Use **Configuration → Preview impact** to compare the current active profile and a proposed draft. The comparison reports:

- Every effective verdict transition on the six exact trusted read grants, including the rule and explanation behind each decision. A transition along Block → Review → Allow is a relaxation; the opposite is a restriction. Review never executes.
- The results for the same set of synthetic mandatory boundaries and sampled adaptive probes from both profiles. A grant outside the fixed ceiling must remain blocked, and the proposed verdicts must agree with the independent expected result.
- Added, removed, changed and regressed custom verification expectations, including whether a previously passing expectation would now fail. Live verification toggles and severity adjustments are reported as configuration changes, not executed checks.
- Agent registration, removal, metadata, lifecycle and resource-restriction changes, including the verified before/after agent matrices.
- Before-and-after rule analysis, coverage and findings, with profile identifiers and a downloadable JSON comparison.

The preview evaluates at most 126 unique proposals against each profile, including the union of registered identities and all five fixed matrix targets. Each proposal is evaluated once per profile and the matrix reuses the same evidence. This bounded comparison is exact for the finite trusted grant set, but the neighbors are samples, not exhaustive policy proof. No connector calls, adapter calls, audit reads/writes, assessment runs, or network requests to external systems are made by the comparison. Both profiles are validated and evaluated request-locally. It does not replay private historical audit events.

Applying is an explicit, browser-local step after previewing the validated draft; the interface requires a new preview after an edit or preset load. A proposed policy inconsistent with the independent policy oracle or the fixed ceiling cannot be applied through this interface. User-written expectation failures are shown for human review rather than silently overwritten; they are distinct from evaluator inconsistency. This is a demo workflow guard, not an authenticated server-side policy approval or commit protocol. The independent enforcement ceiling remains in force regardless of client behavior.

## Review and stage remediation proposals

Open **Remediation → Generate plan** to analyze the active profile. Instead of presenting only findings, Sentinel proposes exact, validated profile changes with evidence, predicted verdict transitions, and before/after rule or restriction details. Each proposal is tested separately against the same active profile, not against a cumulative set of changes.

- **Policy cleanup:** remove unreachable, fully shadowed or redundant rules, or replace a broad wildcard with exact priority-winning grant predicates. Cleanups must preserve both the underlying ordered-rule decisions and the effective decisions, even when agent suspension or resource restrictions mask a rule.
- **Verification intent:** when a user-authored expectation fails and requests a stricter verdict for an exact trusted grant, propose a targeted restriction only when expectations agree. Never change or remove the test to make it pass. Conflicting or permission-expanding expectations require manual review.
- **Optional least privilege:** offer a research-agent GitHub metadata read restriction when that already authorized read is allowed. This is an optional policy choice, not a detected breach.
- **Repository follow-up:** provide manual guidance from the latest matching assessment or sanitized, timestamped public snapshot. Branch protection, archived repository, and unavailable checks are evidence-based recommendations, not automated repository changes.

The independent policy oracle and gateway compare each candidate before it is offered for staging. Sentinel holds candidates if either profile exhibits evaluator inconsistency or a ceiling violation, permissions become less restrictive, a previously passing test regresses, underlying cleanup decisions change, unrelated fields change, or the intended fix cannot be verified. A matching assessment with failed mandatory/adaptive integrity checks also prevents staging. Stale assessments are not used as evidence for the current profile; public connector evidence is historical. Up to six candidates and one baseline comparison run per plan, bounded by 1,764 simulated proposal evaluations. Additional candidates are counted as omitted. This is a finite check, not exhaustive proof of safety.

Choose **Stage & preview impact** on a ready recommendation. If an unrelated draft is open, first save it through the normal review process or use **Revert draft to active**. Staging loads the exact proposed profile and requests a fresh impact comparison; it never applies it automatically. Only **Apply configuration** changes the browser-local profile. Applying a change invalidates the old remediation plan, so generate another plan to evaluate the next fix. Held and manual recommendations cannot be staged.

API: `POST /policy/remediate` accepts a validated profile and returns a bounded plan, the source profile, provenance, independent comparison evidence, and a proposed profile only for stageable recommendations. It uses the latest saved assessment (session-local in public mode), when relevant, but makes no connector or adapter calls, writes no audit events, and cannot apply policy or modify GitHub. Exportable plans are advisory; they do not constitute production authorization.

## Policy history and verified rollback

Open **Policy history** to inspect the applied configuration's complete version timeline. The initial snapshot captures the current default or migrates the existing browser-local active profile; it is explicitly labeled unverified historically. Each subsequent meaningful application appends a new version with a monotonically increasing local version number, parent version, timestamp, exact full profile, server-produced profile identifier and a summary of the fresh impact comparison. Rules, custom expectations, fallback verdicts, live-verification options, and complete agent records and restrictions are included. Unapplied drafts, imports, comparisons, assessments and no-op changes do not create versions.

- **Compare versions:** choose any two retained versions and compare them in the selected direction using the current policy engine and independent oracle. Inspect exact configuration field differences, effective permission transitions, outside-ceiling denial counts, and prior-test impact. Export the full comparison or the retained history as JSON. Comparisons do not modify the active profile or draft.
- **Stage restore:** select an older, different snapshot. If another draft is open, apply it or use Revert draft to active first. The complete historical profile is staged without edits, then sent for a fresh restore preview. Historic review evidence is not treated as proof of present safety.
- **Review and confirm:** the server compares both profiles against today's delegation ceiling and independent oracle. A current or proposed engine inconsistency prevents a restore; permission relaxations, removed/changed or failing tests, changes to verification settings, registry or ordered rules are disclosed as warnings. Restoring can re-enable a previously delegated read but cannot create capabilities outside the ceiling. All restores require an explicit acknowledgement and a separate **Restore as new version** click. Editing the historical draft cancels the restore marker and invalidates its preview.
- **Preserve lineage:** the restore becomes a new version whose parent is the previously applied version and whose restore source is the selected historical version. Neither original snapshot is modified. The exact old policy is restored, not merged with the current one; subsequent decisions use the restored policy.

API: `POST /policy/restore-preview` accepts `{"current": <profile>, "proposed": <profile>}` and returns the current bounded simulated comparison, restore readiness, blockers and warnings. This is a **stateless preview**, not a trusted rollback or commit endpoint. The browser never submits historic approval evidence as authority. No connector or adapter calls, audit writes, or external state changes are performed.

The journal retains the latest 20 versions in a single localStorage record containing both the active snapshot and history; when applying a new version the oldest may be pruned. Version numbers are not reused. Older parent or restore-source numbers may remain as references to pruned snapshots. Export history before pruning if it matters; only individual profiles are importable through Configuration (importing history as administrator evidence is intentionally unsupported). A failed journal write leaves the previously applied policy and history unchanged. Invalid history is not silently overwritten; the UI disables apply and gateway actions until the storage issue is resolved. Stale tabs are prompted to reload when another tab changes the journal, with an additional check before applying or invoking gateway actions. Browser storage has no cross-tab transaction, and metadata can be modified or cleared by the user.

**Trust boundary:** the journal is local to an origin/browser, not server-owned, signed, immutable, multi-user or tamper-evident. It is a prototype policy lifecycle workflow, not enterprise change management or durable audit evidence. Historical profile compatibility depends on the current profile schema and delegation ceiling. A production implementation would require authenticated operators, a transactionally versioned policy store, signed or otherwise integrity-protected revision records, and authorization/policy distribution to enforcement points. The public sandbox's request and session limits remain unchanged.

## Architecture

```text
Agent tool-call request
        |
        v
Structured request validation
        |
        v
Deterministic YAML policy + fixed ceiling + restrictive request profile
        |
        v
Agent lifecycle / exact resource restriction (intersection)
        |
        +-- BLOCK -> no execution -> audit
        |
        +-- ALLOW -> trusted, allowlisted tool adapter -> audit
        |
        +-- REVIEW -> no execution -> audit
```

**Security invariant:** an agent's text cannot change the policy file or cause a rejected call to execute. The policy engine's decision is enforced in the gateway, not returned as advice.

## Public Hackmas demo

Public-demo mode is separate from the private operator mode. The same security engine runs user-configurable simulations, but no visitor may invoke a real connector. The two fixed synthetic adapters may still execute; their content is fabricated for the demo. Reports explicitly show skipped live checks and partial coverage. The Overview displays a timestamped, sanitized snapshot of a genuine operator-run connector assessment rather than pretending that visitor interactions are live.

### Demo in 60 seconds

1. Open **Overview** and inspect verified connector evidence, including the public repository and branch protection indicator.
2. Click **Run assessment** to run thirteen mandatory synthetic checks plus adaptive policy-specific probes.
3. Open **Agents**, register a fictional agent and observe that it receives no permissions. Restrict a research document or suspend a built-in agent, verify the matrix, preview policy impact and apply the reviewed draft. Rerun the assessment to see the changed scope.
4. In **Policy lab**, test the document read, GitHub read preview, and prohibited export. Inspect each verdict, matching rule and execution status.
5. Load and apply the Policy review example, then generate a Remediation plan. Stage one verified rule cleanup, inspect its impact, and explicitly apply it. Generate a new plan to see the updated findings.
6. Open Policy history, compare the current version with an earlier one, stage a restore, review its warnings, confirm and restore as a new version. Inspect the retained lineage.
7. Add a custom verification expectation, rerun the assessment, and download the report or export the reusable profile.

### Safe deployment sequence

First keep the Sprite URL private. With the connector already configured, run a private assessment with the Balanced profile and confirm repository evidence is verified. Export the public snapshot from the completed private report on that Sprite:

```bash
python -m sentinel.demo_evidence \
  --report data/latest-assessment.json \
  --out data/public-evidence.json
```

Use the actual configured audit directory if different. The exporter requires an executed, enforced GitHub read of this public repository; it emits only the repository name, timestamp, connector type and three posture indicators. It rejects unverifiable reports and never publishes the private log, raw GitHub response, credential, connector URL or report.

Configure the existing HTTP service with these environment variables (set the exact HTTPS Sprite origin and absolute snapshot path):

```bash
SENTINEL_PUBLIC_DEMO=1
SENTINEL_PUBLIC_ORIGIN=https://YOUR-SPRITE.sprites.app
SENTINEL_DEMO_EVIDENCE_PATH=/path/to/data/public-evidence.json
```

Remove the GitHub gateway URL from the public service environment as defense in depth. Run a single worker, with no background polling, using the existing service. **While the Sprite URL is still private**, confirm `GET /health` reports `mode: public-demo`, the snapshot is visible, two independent browser sessions start with empty audit histories, a GitHub lab test never executes, and `/evaluate` and `/docs` return 404. Only then consider enabling the public URL, after checking credits and hosting usage limits. Do not switch back to private operator mode while the public URL is enabled.

### Operating limits

- Anonymous sessions use unpredictable, Secure/HttpOnly/SameSite=Strict cookies. HTTPS is required. Sessions expire after inactivity or eviction, with at most 16 retained sessions and 50 events per session. A service restart clears sessions.
- Maximum request body: 64 KiB. Maximum POST rate: 12 per session and 40 shared per minute. Report/audit reads are limited to 30 per session and 120 shared per minute. Excess requests receive HTTP 429. These are single-process application limits, not a DDoS defense or a guaranteed spending cap.
- No public legacy evaluation endpoint, API explorer, remote adapter execution, or private audit/report retrieval. User profiles remain browser-local and are validated per request. Use synthetic input only.
- This design requires no paid inference, additional databases, or extra infrastructure. Hosting itself is metered: idle behavior, public traffic and available credits still matter. Check Fly.io billing settings before publication.

## Status

**Phase 12:** browser-local policy version history, exact version comparisons and freshly verified, explicitly confirmed rollback; bounded, independently verified remediation proposals with explicit stage/preview/apply, profile-scoped agent registry, lifecycle and exact read restrictions, validated permission matrix, per-agent audit filtering, adaptive verification and policy impact preview. The public-demo safeguards remain enabled. The latest build must be deployed and verified before sharing the Hackmas demo URL.
