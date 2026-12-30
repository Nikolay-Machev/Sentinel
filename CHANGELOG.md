# Changelog

Sentinel is a prototype. This summary records the major capabilities of the current Hackmas development series; it is not a separate set of published release tags.

## v0.12 — policy lifecycle

- Browser-local version journal with complete applied profile snapshots, monotonic version numbers and retained lineage.
- Comparison of historical versions using the current policy engine and oracle.
- Restore preview, explicit acknowledgement and rollback as a new version.
- Expanded tests for versioning, journal integrity checks and stale-tab handling.

## Post-v0.12 hardening

- Guided public walkthrough exercises the real gateway, exact scoped restriction, server approval, retest and adaptive assessment. Displays revision-bound results without granting new access or contacting connectors; adds submission and recording checklist.

- Evidence provenance preserves policy verdict separately from fail-closed gateway outcome and records adapter status, policy revision and assessment run. Classifies verified connector reads separately from attempted requests; versioned checksums and summary validation reject corrupted new evidence while clearly labeling legacy records.

- Server-owned active policy: single-use, expiring revision-bound approval, independent re-verification, explicit risk acknowledgement, atomic private persistence and isolated public-session state. All enforced API calls use the active policy.

- Public sandbox admits sessions only on dashboard navigation, protects active visitors from eviction, and enforces idle/absolute expiry, strict route and origin checks, concurrent work and serialized evidence budgets.

- Private operator authentication with an explicit deployment token, strict origin/transport checks, expiring revocable sessions and Bearer clients.
- Anonymous access to private execution, policy, audit and report endpoints denied before dispatch. Public demo remains separate.
- Updated local and Sprite deployment instructions; no additional infrastructure or paid model required.

## Earlier Hackmas milestones

- Default-deny policy and allowlisted execution gateway, structured decision audit and fixed safe/unsafe scenarios.
- Read-only Fly.io Sprites GitHub connector and on-demand repository posture assessment.
- Security dashboard, configurable verification, custom rules and reusable profiles.
- Restricted public sandbox with simulated visitor checks and sanitized historical connector evidence.
- Adaptive policy verification with independent expectations, rule analysis and bounded follow-ups.
- Declared agent registry, suspension and per-resource restrictions, verified draft permission matrix.
- Before/after policy impact preview and explicit application.
- Verified remediation recommendations that preserve the trusted ceiling and require independent preview before applying.

See the [README](README.md) for the current project scope and verification results.
