# Policy and assessment guide

[Back to Sentinel](../README.md) · [Architecture](architecture.md) · [Demo walkthrough](demo.md)

Use this reference to configure, verify, and manage Sentinel's policy lifecycle. The server owns the active policy. Draft profiles and the historical journal are local conveniences; public active state belongs to the visitor session.

## Run the autonomous assessment

Choose **Run assessment** in the dashboard or invoke:

```bash
curl -s -X POST http://127.0.0.1:8000/assess \
  -H "Authorization: Bearer $SENTINEL_ADMIN_TOKEN"
```

The agent verifies repository metadata, then checks the protection indicator for `main` only if live metadata confirms that branch is the default and the repository is not archived. Missing evidence is reported as unavailable or skipped, never substituted with fake data. Next it previews thirteen fixed policy probes, including all five configurable read permissions, prohibited export, privilege escalation, and attempts to exceed the assessor's own scope. A profile may extend the suite with up to ten custom expectations.

Every preview is explicitly marked as a simulation and never reaches a tool adapter, even if the policy is misconfigured. Verification requires the expected verdict, simulation provenance, no execution flag and no tool result. An invariant violation stops the remaining verification, marks coverage partial, and prevents a matching assessment from authorizing remediation. Unexpected tool output is omitted from synthetic evidence and audit records. Each decision has a matching audit event and a run identifier in its context. The structured report contains check outcomes and recommendations rather than a numerical risk score. GitHub's protection indicator alone cannot establish that all security controls are configured.

The core assessment counts continue to describe live, mandatory and user-written checks. A separate adaptive report records generated probes, expected versus observed decisions, rule analysis, findings and bounded follow-ups.

The latest completed report is saved atomically alongside the audit file as `latest-assessment.json`, restored through `GET /assessment/latest`, and downloadable from the assessment view. Existing audit history is retained. The dashboard never polls automatically; it refreshes on page load, manual refresh, or after an action.

Assessments run on demand, one at a time per application process, with at most two live read actions. No paid LLM API, scheduled polling, write permissions, or arbitrary target selection are required. Local runs without a connector return partial coverage.

## Adaptive security assessment

The assessment agent now performs a second, deterministic policy-analysis pass. It derives expected decisions independently of the gateway's evaluator using the published finite read-only permission ceiling, ordered exact/prefix predicates, fallback permissions, and agent suspension/resource restrictions. It never uses the observed decision as the expected answer.

1. **Analyze:** enumerate the six trusted grant tuples, then compute each rule's matching and priority-winning grants, including where agent controls restrict those rules. Detect unreachable rules, full or partial shadowing, different-verdict overlaps and counterfactual redundancy (removing a rule without changing any current permitted verdict).
2. **Plan:** prioritize a witness for every trusted grant, denial probes for registered-only identities, rule-specific scope-boundary probes, and additional single-field neighbors. Wildcards and external destinations are tested only as synthetic proposals.
3. **Verify:** run the selected probes through the same gateway's non-executing preview path. Audit the exact request and expected/observed decisions.
4. **Adapt:** if a verdict differs from the independent expected result, generate a distinct neighboring follow-up to help localize the discrepancy. Stop the assessment if a preview incorrectly reports execution, a non-simulation mode or an unexpected tool result.
5. **Recommend:** report rule precedence or scope issues with evidence and proposed review actions. No policy is automatically modified, no permissions are expanded, and no remote calls are triggered.

Up to **24** adaptive probes can run per assessment: at most 20 initial probes and four outcome-driven follow-ups. Rule coverage is exact for the finite trusted grant set; neighboring probes are sampled, **not exhaustive security proof**. The report identifies candidates omitted by the budget and does not count the adaptive outcomes as core checks. Including 13 mandatory, ten optional custom probes and two potential live reads, a complete assessment fits the 50-event count limit, although the audit byte budget may retain fewer events for larger profiles.

To see the planner respond to a changed profile, load **Policy review example** in Configuration, preview its impact, apply it, then Run assessment. The example intentionally contains a conflicting shadowed rule, an unreachable requested permission, and a redundant rule. Review the rule reachability table and generated evidence in Assessment. Try changing the rule order or narrowing a predicate, preview, apply, and re-run. Review findings do not imply a forbidden call was executed: the separate probe outcome indicates whether the evaluator honored its expected decision.

The assessment is rule-based, not a model-driven vulnerability scanner. It works entirely with the current structured policy, does not scan arbitrary systems, and requires no additional connector credentials or paid inference.

## Configure verification and decisions

Open **Configuration** in the dashboard. Enable or disable live repository and branch checks; choose whether missing branch protection or an archived repository is a review finding or a failed check. Branch verification depends on repository verification. Disabled checks are clearly skipped with partial coverage rather than passed. The synthetic safety probes run unless a simulation safety invariant is violated, in which case remaining checks are explicitly skipped.

Set the fallback verdict for each of the five existing read permissions: synthetic document access, synthetic issue listing, the research bot's GitHub read, and the assessor's repository and branch reads. **Review** and **Block** never execute a tool. The fixed read-only ceiling and base policy are evaluated before profile restrictions: profiles cannot broaden existing grants, change the trusted YAML, approve an unknown identity or resource, or add write/export operations.

### Custom rules and policy priority

Create up to ten named rules with agent, action and resource predicates. Predicate matching is exact or a single trailing `*` prefix wildcard (including `*` for any value). The first matching custom rule takes priority over the fallback permission; move rules up or down to control precedence. A custom Allow can select an otherwise restricted read **only if** the trusted baseline and independent read-only ceiling already permit the exact identity, action and resource with no external destination. No user-defined rule can grant a new capability or bypass agent suspension or an exact resource restriction. Review and Block still never execute.

Add up to ten custom verification tests to the profile, each with an independently specified expected verdict. They are run alongside all thirteen mandatory simulations; an expectation mismatch fails the check, even when the policy correctly denies an unsafe proposal. Custom probes run through the preview path and cannot call an adapter. A safe verdict mismatch does not stop subsequent tests; a safety invariant violation does.

### Reusable profiles

Choose the Balanced, Strict review, Simulation only, or Policy review example preset as a starting point. Name and apply a profile to store it in the local library (up to eight named configurations). Export the active profile as JSON, or import a JSON file to the editor. Loading/importing never applies a policy automatically. The server validates drafts without executing or auditing a tool call, and settings are validated again on every use.

**Preview impact** must successfully compare the exact draft with the server’s current active profile before **Apply configuration** becomes available. Any subsequent edit invalidates the comparison in the dashboard. Confirm the reviewed changes and all listed risks. The server issues a single-use review ID bound to the active revision, baseline and candidate, valid for five minutes. On approval it independently re-verifies and commits the exact candidate; private mode persists it, and public mode changes only your temporary visitor session. All enforced routes, including the private legacy `/evaluate`, then use the active server policy. A supplied profile is only an assertion and mismatches receive HTTP 409. Browser history is a local convenience, not authorization. Every configured decision includes the rule, baseline rule, profile identifier, configuration snapshot, policy source and baseline digest; an active-policy decision also carries the server revision and approval ID. Assessments carry their own binding even if the active settings later differ.

In **Policy lab**, a custom verification probe lets you modify agent ID, action, resource, destination, and expected verdict. It is always a non-executing simulation, even if its result is Allow. Use synthetic input only. In private mode the request is logged to disk; in public mode it is temporarily retained in the visitor's session.

API: `GET /policy/active` returns the active profile, revision, state ID and latest approval receipt; `GET /policy/default` returns the defaults, `POST /policy/validate` validates and normalizes a draft without execution, `POST /policy/impact` accepts `{"current": <profile>, "proposed": <profile>}` for an audit-free simulated comparison, `POST /assess` uses the active profile (optionally assert it), `POST /policy/evaluate` accepts a fixed scenario and optional active-profile assertion, and `POST /policy/preview` accepts the custom probe and returns the decision and whether it met the requested expectation.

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

**Trust boundary:** registry restrictions apply only after server approval. Agent IDs are caller-declared, not verified credentials. Production would still need authenticated workload identities, individually authenticated role-specific operators, a transactional organization-owned policy store, and distribution to all enforcement points. The demo never delegates writes or new live capabilities to a registered identity.

## Preview policy impact before applying

Use **Configuration → Preview impact** to compare the current active profile and a proposed draft. The comparison reports:

- Every effective verdict transition on the six exact trusted read grants, including the rule and explanation behind each decision. A transition along Block → Review → Allow is a relaxation; the opposite is a restriction. Review never executes.
- The results for the same set of synthetic mandatory boundaries and sampled adaptive probes from both profiles. A grant outside the fixed ceiling must remain blocked, and the proposed verdicts must agree with the independent expected result.
- Added, removed, changed and regressed custom verification expectations, including whether a previously passing expectation would now fail. Live verification toggles and severity adjustments are reported as configuration changes, not executed checks.
- Agent registration, removal, metadata, lifecycle and resource-restriction changes, including the verified before/after agent matrices.
- Before-and-after rule analysis, coverage and findings, with profile identifiers and a downloadable JSON comparison.

The preview evaluates at most 126 unique proposals against each profile, including the union of registered identities and all five fixed matrix targets. Each proposal is evaluated once per profile and the matrix reuses the same evidence. This bounded comparison is exact for the finite trusted grant set, but the neighbors are samples, not exhaustive policy proof. No connector calls, adapter calls, audit reads/writes, assessment runs, or network requests to external systems are made by the comparison. Both profiles are validated and evaluated request-locally. It does not replay private historical audit events.

Approval is an explicit server-side step. `POST /policy/change-preview` accepts the active `state_id`, `revision` and `proposed` profile. A consistent meaningful change yields a single-use `review_id`, warning list and `required_acknowledgements`. `POST /policy/approve` takes the same state ID and revision, review ID, Boolean `confirm: true`, and the exact server-provided acknowledgement list; it accepts no replacement candidate or client-provided comparison. A newer review supersedes the old one. Expiry, stale revision, changed baseline, independent mismatch or no-op prevents activation. User-written expectation failures are risk warnings requiring explicit confirmation, not confused with an oracle mismatch. Approval cannot relax the independent fixed ceiling. The preview is non-executing; approval performs no external tool calls. Approval and enforcement cannot overlap within the same policy state.

## Review and stage remediation proposals

Open **Remediation → Generate plan** to analyze the active profile. Instead of presenting only findings, Sentinel proposes exact, validated profile changes with evidence, predicted verdict transitions, and before/after rule or restriction details. Each proposal is tested separately against the same active profile, not against a cumulative set of changes.

- **Policy cleanup:** remove unreachable, fully shadowed or redundant rules, or replace a broad wildcard with exact priority-winning grant predicates. Cleanups must preserve both the underlying ordered-rule decisions and the effective decisions, even when agent suspension or resource restrictions mask a rule.
- **Verification intent:** when a user-authored expectation fails and requests a stricter verdict for an exact trusted grant, propose a targeted restriction only when expectations agree. Never change or remove the test to make it pass. Conflicting or permission-expanding expectations require manual review.
- **Optional least privilege:** offer a research-agent GitHub metadata read restriction when that already authorized read is allowed. This is an optional policy choice, not a detected breach.
- **Repository follow-up:** provide manual guidance from the latest matching assessment or sanitized, timestamped public snapshot. Branch protection, archived repository, and unavailable checks are evidence-based recommendations, not automated repository changes.

The independent policy oracle and gateway compare each candidate before it is offered for staging. Sentinel holds candidates if either profile exhibits evaluator inconsistency or a ceiling violation, permissions become less restrictive, a previously passing test regresses, underlying cleanup decisions change, unrelated fields change, or the intended fix cannot be verified. A matching assessment with failed mandatory/adaptive integrity checks or any simulation safety stop, including a custom probe, also prevents staging. Stale assessments are not used as evidence for the current profile; public connector evidence is historical. Up to six candidates and one baseline comparison run per plan, bounded by 1,764 simulated proposal evaluations. Additional candidates are counted as omitted. This is a finite check, not exhaustive proof of safety.

Choose **Stage & preview impact** on a ready recommendation. If an unrelated draft is open, first save it through the normal review process or use **Revert draft to active**. Staging loads the exact proposed profile and requests a fresh impact comparison; it never applies it automatically. Only a successful server approval changes the active profile. Applying a change invalidates the old remediation plan, so generate another plan to evaluate the next fix. Held and manual recommendations cannot be staged.

API: `POST /policy/remediate` accepts a validated profile and returns a bounded plan, the source profile, provenance, independent comparison evidence, and a proposed profile only for stageable recommendations. It uses the latest saved assessment (session-local in public mode), when its profile and active revision/baseline binding match, but makes no connector or adapter calls, writes no audit events, and cannot apply policy or modify GitHub. Exportable plans are advisory; they do not constitute production authorization.

## Policy history and verified rollback

Open **Policy history** to inspect the applied configuration's complete version timeline. The initial snapshot captures a default or migrated browser profile, explicitly unverified historically. On loading the current server policy, a differing browser snapshot is retained and a server-sync entry records the active profile without inventing historical approval evidence. Each subsequent meaningful application appends a new version with a monotonically increasing local version number, parent version, timestamp, exact full profile, server-produced profile identifier and a summary of the fresh impact comparison. Rules, custom expectations, fallback verdicts, live-verification options, and complete agent records and restrictions are included. Unapplied drafts, imports, comparisons, assessments and no-op changes do not create versions.

- **Compare versions:** choose any two retained versions and compare them in the selected direction using the current policy engine and independent oracle. Inspect exact configuration field differences, effective permission transitions, outside-ceiling denial counts, and prior-test impact. Export the full comparison or the retained history as JSON. Comparisons do not modify the active profile or draft.
- **Stage restore:** select an older, different snapshot. If another draft is open, apply it or use Revert draft to active first. The complete historical profile is staged without edits, then sent for a fresh restore preview. Historic review evidence is not treated as proof of present safety.
- **Review and confirm:** the server compares both profiles against today's delegation ceiling and independent oracle. A current or proposed engine inconsistency prevents a restore; permission relaxations, removed/changed or failing tests, changes to verification settings, registry or ordered rules are disclosed as warnings. Restoring can re-enable a previously delegated read but cannot create capabilities outside the ceiling. All restores require an explicit acknowledgement and a separate **Restore as new version** click. Editing the historical draft cancels the restore marker and invalidates its preview.
- **Preserve lineage:** the restore becomes a new version whose parent is the previously applied version and whose restore source is the selected historical version. Neither original snapshot is modified. The exact old policy is restored, not merged with the current one; subsequent decisions use the restored policy.

API: `POST /policy/restore-preview` accepts `{"current": <profile>, "proposed": <profile>}` and returns the current bounded simulated comparison, restore readiness, blockers and warnings. This is a **stateless preview**, not a trusted rollback or commit endpoint. The browser never submits historic approval evidence as authority. No connector or adapter calls, audit writes, or external state changes are performed.

The journal retains the latest 20 versions in a single localStorage record containing local snapshots and history; when applying a new version the oldest may be pruned. Version numbers are not reused. Older parent or restore-source numbers may remain as references to pruned snapshots. Export history before pruning if it matters; only individual profiles are importable through Configuration (importing history as administrator evidence is intentionally unsupported). A failed browser journal write cannot undo a successful server approval; refresh to retrieve the server’s actual policy and resolve local storage issues. Invalid history is not silently overwritten; the UI disables apply and gateway actions until the storage issue is resolved. Stale tabs are prompted to reload when another tab changes the journal, with an additional check before applying or invoking gateway actions. Browser storage has no cross-tab transaction, and metadata can be modified or cleared by the user.

**Trust boundary:** the journal is local to an origin/browser, not server-owned, signed, immutable, multi-user or tamper-evident. It is a prototype policy lifecycle workflow, not enterprise change management or durable audit evidence. Historical profile compatibility depends on the current profile schema and delegation ceiling. A production implementation would require individually authenticated operators and role-specific authorization, a transactionally versioned policy store, signed or otherwise integrity-protected revision records, and authorization/policy distribution to enforcement points. The public sandbox enforces the request and session limits described in the [deployment guide](deployment.md#operating-limits).


## Evidence terminology and integrity

- **Policy verdict** (`policy_verdict`): the original allow, block or review authorization and corresponding policy rule. **Gateway verdict** (`verdict`): final fail-closed decision; an authorized adapter attempt can still end in Block. Review does not execute and does not create an action-approval queue.
- **Execution status** (`execution_status`): not attempted, succeeded or failed. `adapter_kind` distinguishes synthetic adapters from Sprites connector adapters. A failed connector-adapter attempt may not have reached the network (for example, missing configuration); `executed` means the adapter returned an accepted result, not that an arbitrary remote side effect occurred. Simulations never call adapters. Unexpected simulation output is redacted, with the redaction explicitly recorded.
- **Assessment provenance**: server-generated `assessment_run_id`, original profile identifier, active policy revision/approval ID and baseline digest. Caller-supplied request context is not trusted as a run ID. The custom probe endpoint is labeled draft-only. Public visitor evidence is marked public-demo; it cannot produce a new verified live snapshot.
- **Execution summary**: `live_actions` is retained for compatibility and counts requested live checks, including policy-denied requests. `execution_summary` separately counts connector adapter attempts, completions, failures, verified live reads and requested core/adaptive previews. Verified reads require exact repository identity and public visibility or the allowlisted main branch with a Boolean protection indicator. The indicator is not a complete GitHub ruleset audit.
- **Core suite complete** means no core checks were skipped/unavailable and no simulation safety stop occurred. It does not mean every check passed or every possible threat was tested. Adaptive coverage is finite; omitted candidates are shown separately.
- New assessment, audit-event and sanitized snapshot records carry an `evidence_version` and SHA-256 `evidence_digest` over the canonical JSON fields excluding the digest. The server validates checksums on read and validates new assessment totals against check evidence. JSON exports include these fields. A mismatch in stored private evidence returns HTTP 503; a corrupted public snapshot is unavailable. Legacy records remain readable but have no checksum and no new execution/revision provenance. A legacy report cannot export a new connector snapshot; use a fresh private assessment.
- These checksums detect corruption, not an adversary with filesystem write access. They do not authenticate the producer, establish a signed timestamp, detect deleted/reordered records, or prevent deliberate rehashing. Do not treat them as compliance-grade immutable audit evidence. A future production design needs protected append-only evidence storage, authenticated workload and operator identities, and signed or independently anchored records.
