# Hackmas submission and demo readiness

[Back to Sentinel](../README.md) · [Deployment](deployment.md) · [Demo walkthrough](demo.md)

## Submission fields

Use these descriptions after verifying the final deployment.

| Field | Suggested submission |
| --- | --- |
| Agent name | Sentinel |
| What it does | Sentinel is an autonomous AI-agent security control plane prototype that evaluates proposed tool actions before dispatch, blocks undelegated or risky operations, and independently verifies the active policy through adaptive synthetic probes. It also checks GitHub repository posture through a read-only Sprites connector and requires explicit approval for policy changes. |
| Connector | Fly.io Sprites Custom API connector to the GitHub REST API (read-only fine-grained credentials scoped to the Sentinel repository). |
| Code | https://github.com/Nikolay-Machev/Sentinel |
| Demo | https://http--sentinel-gateway--default--nikolay-machev.sprites.app — verified December 31, 2026; last verified deployed application revision [`2d2c391`](https://github.com/Nikolay-Machev/Sentinel/commit/2d2c391e2b320ab49e7481909906ef75c69d53e6). |
| Social post | [Hackmas submission post](https://www.linkedin.com/feed/update/urn:li:activity:7544218876314550272/). |

For the optional judges' note: Sentinel uses one Sprite for its FastAPI gateway, autonomous assessor and dashboard. The Sprites gateway mediates credentials; Sentinel enforces a separate code-owned delegation ceiling and server-approved policy. Public visitors can exercise actual local policy decisions and synthetic verification in isolated sessions, without receiving connector credentials or issuing real external calls. The historical connector snapshot comes from a private operator assessment. No external model inference is required. The prototype protects actions routed through its gateway; it is not a general-purpose sandbox or production workload-identity service.

Enter contact details privately in the submission form. Deadline specified by the organizer: January 1, 11:59 PM Pacific; winners announced by January 7.

## Suggested recording (about 90–120 seconds)

Record only the public sandbox. Do not display operator authentication, tokens, private logs, service configuration, or connector identifiers.

| Approximate time | Show | Narration |
| --- | --- | --- |
| 0–15s | Overview, historical connector evidence | “Sentinel is a security control plane for AI agents. It runs on a Fly.io Sprite; this timestamped snapshot comes from an authorized GitHub connector assessment.” |
| 15–35s | Guided demo → Compare decisions | “The same gateway allows a delegated synthetic read and blocks the export proposal before dispatch. Every decision has an explanation and execution evidence.” |
| 35–65s | Stage restriction and inspect the guided impact and risk acknowledgement | “Operators can restrict a specific agent and resource. The server reviews the exact proposed change, requires explicit approval, and independently verifies it before activating a new revision.” |
| 65–80s | Apply the reviewed restriction and retest | “The identical read is now blocked. This is a real policy change in my isolated public visitor session.” |
| 80–110s | Run autonomous assessment; show report and audit | “The assessor generates policy-specific synthetic probes and records outcomes against the approved revision. Public visitors cannot execute external connector reads; the historical snapshot is separate.” |

Only describe outcomes actually observed; if the before/after sequence differs, correct or explain it before recording. A fresh visitor starts with the default Balanced policy. The tour uses no paid inference or background polling. Sprite hosting is still metered.

## Final consolidated deployment and smoke test

This checklist is intentionally not an automated provisioning command. Complete it on the existing Sprite when its owner has authorized hosting usage.

- [x] Merge the final application PR and verify the exact deployed application commit (`2d2c391`) and [green CI](https://github.com/Nikolay-Machev/Sentinel/actions/runs/53046879403).
- [x] Test private startup and unauthenticated operator access on loopback for `f16a739`; stage `2d2c391` in a separate checkout, preserve the prior release, and verify compatible dependencies and the checksum-checked public snapshot.
- [x] Run an authenticated private assessment on December 31 (`f16a739`): 15 passed, 0 review, 0 failed; two verified read-only connector reads, zero connector failures; GitHub reported main protected.
- [x] Export a new sanitized snapshot using the [safe deployment sequence](deployment.md#safe-deployment-sequence). Preserve that snapshot in `2d2c391`. The public dashboard displays its historical timestamp and protected branch indicator separately from public simulations.
- [x] Register the restricted public-demo service with the canonical HTTPS origin, remove private credentials and connector URL from the public process, and confirm its public-demo health response.
- [x] Verify public sandbox isolation in integration tests (two independent sessions, blocked private endpoints, preview-only GitHub reads, no live connector execution); confirm the public HTTPS health check and dashboard.
- [x] Complete the main guided tour on deployed revision `2d2c391` in an anonymous desktop browser on December 31: Allow/Block comparison, server-reviewed one-resource restriction, explicit approval, revision 2, Allow-to-Block retest and a new assessment (13 core passed, 2 remote checks skipped, 12 adaptive probes, zero failures, zero verified live reads). Confirm cached-asset version `0.12.5`, the guided layout, neutral labeling of expected public skips, cleared navigation notifications and historical main protection.
- [ ] Optional further UX verification: evidence modals, reload and session-expiry behavior, browser console, mobile layout and keyboard navigation. Recheck the public URL after any deployment.
- [x] Record the video, publish the social post, and submit the Hackmas form.
- [ ] Update the release tag or notes if desired, only after verifying any later deployed revision.
- [ ] Monitor hosting usage throughout judging. Disable public access and suspend the Sprite after it is no longer needed. Do not assume a free trial, on-demand sleep or rate limits guarantee zero cost.

