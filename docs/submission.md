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
| Demo | https://http--sentinel-gateway--default--nikolay-machev.sprites.app — verified December 29, 2026; deployed application revision [`7fe00cb`](https://github.com/Nikolay-Machev/Sentinel/commit/7fe00cb90d56c2d5a980676ac01bda79b3844283). |
| Social post | Add the URL of your own post tagging @flydotio after publication. |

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

- [x] Merge the final application PR and verify the exact deployed main commit (`7fe00cb`) and [green CI](https://github.com/Nikolay-Machev/Sentinel/actions/runs/52658357275).
- [x] While the Sprite endpoint is private, stage the new revision, preserve the existing checkout and copied protected data, verify startup and reject unauthenticated operator access.
- [x] Run a fresh authenticated private assessment: 14 passed, 1 review (branch protection indicator), 0 failed; two verified read-only connector reads, zero connector failures.
- [x] Export a new sanitized snapshot using the [safe deployment sequence](deployment.md#safe-deployment-sequence). The public dashboard displays its historical timestamp separately from public simulations.
- [x] Register the restricted public-demo service with the canonical HTTPS origin, remove private credentials and connector URL from the public process, and verify the service while its URL remains private.
- [x] Verify public sandbox isolation using two independent session cookies, blocked private endpoints, simulated GitHub reads and no live connector execution; confirm the public HTTPS health check and dashboard.
- [x] Complete the main guided tour in an anonymous desktop browser: Allow/Block comparison, server-reviewed one-resource restriction, explicit approval, revision 2, Allow-to-Block retest and a new assessment (13 core passed, 2 remote checks skipped, 12 adaptive probes, zero failures, zero verified live reads).
- [ ] Optional further UX verification: evidence modals, reload and session-expiry behavior, browser console, mobile layout and keyboard navigation. Recheck the public URL before submission.
- [ ] Tag or update the final Hackmas release only after confirming the deployed commit. Record the video, publish your post tagging @flydotio, verify all public links as a signed-out visitor, and submit the form.
- [ ] Monitor hosting usage throughout judging. Disable public access and suspend the Sprite after it is no longer needed. Do not assume a free trial, on-demand sleep or rate limits guarantee zero cost.

