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
| Demo | https://sentinel-gateway-caont.sprites.app — confirm accessibility and the deployed revision before submitting. |
| Social post | Add the URL of your own post tagging @flydotio after publication. |

For the optional judges' note: Sentinel uses one Sprite for its FastAPI gateway, autonomous assessor and dashboard. The Sprites gateway mediates credentials; Sentinel enforces a separate code-owned delegation ceiling and server-approved policy. Public visitors can exercise actual local policy decisions and synthetic verification in isolated sessions, without receiving connector credentials or issuing real external calls. The historical connector snapshot comes from a private operator assessment. No external model inference is required. The prototype protects actions routed through its gateway; it is not a general-purpose sandbox or production workload-identity service.

Enter contact details privately in the submission form. Deadline specified by the organizer: January 1, 11:59 PM Pacific; winners announced by January 7.

## Suggested recording (about 90–120 seconds)

Record only the public sandbox. Do not display operator authentication, tokens, private logs, service configuration, or connector identifiers.

| Approximate time | Show | Narration |
| --- | --- | --- |
| 0–15s | Overview, historical connector evidence | “Sentinel is a security control plane for AI agents. It runs on a Fly.io Sprite; this timestamped snapshot comes from an authorized GitHub connector assessment.” |
| 15–35s | Guided demo → Compare decisions | “The same gateway allows a delegated synthetic read and blocks the export proposal before dispatch. Every decision has an explanation and execution evidence.” |
| 35–65s | Stage restriction and inspect Configuration's impact and risk acknowledgement | “Operators can restrict a specific agent and resource. The server reviews the exact proposed change, requires explicit approval, and independently verifies it before activating a new revision.” |
| 65–80s | Return to guided demo and retest | “The identical read is now blocked. This is a real policy change in my isolated public visitor session.” |
| 80–110s | Run autonomous assessment; show report and audit | “The assessor generates policy-specific synthetic probes and records outcomes against the approved revision. Public visitors cannot execute external connector reads; the historical snapshot is separate.” |

Only describe outcomes actually observed; if the before/after sequence differs, correct or explain it before recording. A fresh visitor starts with the default Balanced policy. The tour uses no paid inference or background polling. Sprite hosting is still metered.

## Final consolidated deployment and smoke test

This checklist is intentionally not an automated provisioning command. Complete it on the existing Sprite when its owner has authorized hosting usage.

- [ ] Merge the final PR, verify the exact main commit and green CI; record that commit in release notes.
- [ ] While the Sprite endpoint is private, deploy that revision using the existing service. Preserve protected policy/evidence files, check startup and confirm the authenticated operator workflow.
- [ ] Verify the private server's active policy; approve Balanced if necessary using the normal review flow. Run a new private assessment and confirm two verified connector reads, expected repository/default branch, execution status, policy revision and checksum. Investigate any failure rather than labeling an attempted request as a verified read.
- [ ] Export a new sanitized snapshot using the [safe deployment sequence](deployment.md#safe-deployment-sequence), pointing to the actual configured report and snapshot paths. Never copy private logs or reports into a publicly served directory.
- [ ] Change to the restricted public-demo configuration with the exact HTTPS origin, remove private credentials and connector URL from the public process, and keep the endpoint private while checking the mode and public restrictions.
- [ ] Confirm the public endpoint has a valid snapshot, no arbitrary execution/management routes and no real connector dispatch. Ensure hosting credits and billing limits are acceptable before making the URL public.
- [ ] In a fresh anonymous browser: verify the page loads without JavaScript errors; complete the guided tour (Allow/Block, explicit preview/approval, Allow-to-Block retest and fresh report). Check the revision and evidence modal. Reload and confirm the active visitor policy persists but walkthrough progress resets.
- [ ] In a different browser profile, verify a fresh Balanced revision, empty audit and no previous visitor report. Check mobile layout, keyboard navigation, and clear handling of rate limits/session expiry.
- [ ] Verify the GitHub read preview cannot execute and the exported assessment correctly states zero verified live reads. Confirm the historical snapshot retains its operator timestamp.
- [ ] Tag or update the final Hackmas release only after confirming the deployed commit. Record the video, publish your post tagging @flydotio, verify all public links as a signed-out visitor, and submit the form.
- [ ] Monitor hosting usage throughout judging. Disable public access and suspend the Sprite after it is no longer needed. Do not assume a free trial, on-demand sleep or rate limits guarantee zero cost.

