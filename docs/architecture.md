# Architecture and trust boundaries

[Back to Sentinel](../README.md) · [Policy guide](policy-guide.md) · [Security policy](../SECURITY.md)

Sentinel separates policy evaluation, mediated execution, verification, and policy editing. The current prototype runs these components in a single Python service. A future control plane can distribute enforcement without relying on an agent to obey prompt instructions.

## Runtime decision path

```mermaid
flowchart TD
    R["Structured ActionRequest"] --> V["Validate request and profile"]
    V --> B["Trusted YAML policy"]
    B --> C["Independent fixed delegation ceiling"]
    C --> P["First matching profile rule or fallback"]
    P --> I["Agent lifecycle and resource restrictions"]
    I --> J{"Effective verdict"}
    J -->|Allow in enforced mode| T["Fixed tool adapter"]
    J -->|Block / Review / Preview| N["No adapter execution"]
    T --> E["Structured decision and audit event"]
    N --> E
```

A rule is not an arbitrary tool definition. All executable operations must already be delegated by the code-owned permission ceiling and base policy. Rules and fallback permissions select verdicts only within this ceiling; suspension and resource restrictions can further reduce authority. A simulation goes through the preview path and never executes a tool even when its verdict is Allow.

The fixed ceiling contains six trusted agent/action/resource tuples across five action/resource targets. Registration alone provisions no permission. The diagram depicts profile-aware dashboard and assessment requests; the private legacy evaluation endpoint uses the trusted server default policy instead of a browser profile. The connector binds to the single public Sentinel repository; a request cannot supply a GitHub URL or select a different repository.

## Assessment and change lifecycle

```mermaid
flowchart LR
    A["On-demand assessment"] --> L["Optional live repository reads"]
    A --> S["Mandatory + custom probes"]
    A --> O["Independent oracle and adaptive probes"]
    L --> R["Evidence report"]
    S --> R
    O --> R
    R --> M["Remediation proposal"]
    U["Operator draft"] --> P["Impact preview"]
    M --> P
    P --> H["Explicit apply"]
    H --> J["Browser-local version journal"]
    J --> K["Fresh restore preview"]
    K --> H
```

The assessor can make up to two bounded live GitHub reads in private mode. Its synthetic verification covers fixed scenarios and user expectations; the adaptive pass separately derives expected verdicts without using the gateway's observed result as the answer. It analyzes the finite permission set, probes rule boundaries and adds follow-ups after mismatches. These are checks over known grants and sampled neighboring requests, not exhaustive proof.

Impact previews and remediation comparisons are non-executing and audit-free. A remediation candidate is staged rather than automatically applied; a fresh comparison is required before committing changes in the dashboard. Rollback is another explicitly previewed configuration change, recorded as a new local version. The UI's apply step is not a server-side, authenticated commit.

## Module map

| Module | Responsibility |
| --- | --- |
| [`models.py`](../sentinel/models.py), [`policy.py`](../sentinel/policy.py) | Structured tool requests, decisions and base YAML policy |
| [`gateway.py`](../sentinel/gateway.py) | Enforce or simulate a decision; mediate adapter execution |
| [`profiles.py`](../sentinel/profiles.py), [`registry.py`](../sentinel/registry.py) | Validated profile rules, verification settings and agent restrictions |
| [`tools.py`](../sentinel/tools.py), [`connectors.py`](../sentinel/connectors.py) | Fixed synthetic tools and Sprites gateway integration |
| [`agent.py`](../sentinel/agent.py), [`verification.py`](../sentinel/verification.py), [`adaptive.py`](../sentinel/adaptive.py) | Assessment planner, verification expectations, independent rule analysis and probes |
| [`matrix.py`](../sentinel/matrix.py), [`impact.py`](../sentinel/impact.py) | Verified permission matrix and comparative policy evaluation |
| [`remediation.py`](../sentinel/remediation.py), [`versioning.py`](../sentinel/versioning.py) | Verified candidates and restore previews |
| [`audit.py`](../sentinel/audit.py), [`reports.py`](../sentinel/reports.py) | Private audit and assessment persistence |
| [`demo.py`](../sentinel/demo.py), [`demo_evidence.py`](../sentinel/demo_evidence.py) | Public session controls and sanitized connector evidence |
| [`auth.py`](../sentinel/auth.py) | Private operator transport, authentication and session boundary |
| [`api.py`](../sentinel/api.py), [dashboard](../sentinel/static/) | FastAPI routes, dashboard, browser-local profiles and version journal |
| [Default policy](../policies/default.yaml), [tests](../tests/) | Code-owned policy and regression suite |

## Trust and deployment

| Boundary | Current design | Limitation |
| --- | --- | --- |
| Operator access | Fail-closed deployment token, opaque expiring browser sessions, same-origin mutation checks and validated transport | Single shared operator role, no federated identity or multi-user separation |
| Agent identity | Declared IDs with finite delegated grants | No verified workload identity; IDs are not credentials |
| Policy | Trusted baseline and independent fixed ceiling; validated per-request restrictions | Browser profile is not the authoritative organization policy |
| Execution | Allowlisted adapters with policy checks before dispatch | No OS-level sandbox or protection for tools called outside Sentinel |
| Credentials | Fine-grained read-only GitHub token held by Sprites gateway | Access must also be scoped and maintained by the operator |
| Audit | Private local JSONL; public bounded visitor-session data | Not centralized, immutable or tamper-evident |
| Policy versions | Browser-local journal with explicit preview/apply/restore | No durable multi-user transaction, signed revisions or authenticated approval |
| Public demo | Separate mode, no remote execution, non-evicting session admission, bounded concurrency/JSON complexity and serialized evidence budgets | Not a hardened public multi-tenant platform or guaranteed cost ceiling |

The [deployment guide](deployment.md) explains how to verify private mode and configure the restricted demo before any public exposure.

## Roadmap

The next development direction is an **authenticated central control plane with distributed policy enforcement**. This is the product vision, not part of the current release.

1. **Trusted identities and administration:** extend single-operator authentication to distinct administrators, roles and verified workloads; bind each workload to scoped credentials and isolate organizational tenants.
2. **Authoritative policy lifecycle:** server-owned revisions, revision-based concurrency control, authenticated approvals and integrity-protected history.
3. **Distributed enforcement:** lightweight enforcement points adjacent to agent runtimes, service adapters with scoped credentials, policy distribution and explicit failure/availability semantics.
4. **Audit and observability:** durable, structured evidence storage, policy-version provenance, cross-agent analysis, alerting and privacy-aware retention.
5. **Verification and integration:** larger test corpora, policy invariants, threat-model-specific adversarial testing, performance measurement and additional carefully scoped tool adapters.

The purpose is to make large-scale internal agent adoption safer and more governable, rather than promise that arbitrary AI workloads can be made universally safe.
