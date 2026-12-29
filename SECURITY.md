# Security policy

Sentinel v0.12 is an experimental security gateway and policy-verification prototype. It is intended for synthetic scenarios and narrowly scoped read-only repository checks, not for untrusted production workloads or sensitive data.

## Security assumptions

- The operator controls the application, trusted YAML policy, delegation ceiling and infrastructure.
- Enforcement applies to structured requests routed through Sentinel, not arbitrary agent shell processes or direct network access.
- The read-only Sprites connector uses a fine-grained GitHub token scoped to the intended repository. Store it in the connector, never in the code or browser.
- Private mode requires a unique high-entropy deployment operator token and exact origin. The app protects private routes with Bearer authentication or revocable, expiring browser sessions, verifies browser mutation origins, and requires HTTPS except explicit loopback-only HTTP. Preserve the private Sprite endpoint or other infrastructure access restrictions. The shared operator credential is not a verified workload identity or multi-user role system.
- Public demo mode disables remote adapter execution and private audit/report access, isolates visitor sessions, allows only explicit public routes and methods, requires same-origin mutations, and bounds admission, concurrent work, request complexity, and retained evidence bytes. Shared single-process limits can be exhausted; they are not a DDoS defense or spending guarantee.
- Profiles and the version journal are browser-local and remain on the device after sign-out. They do not provide authenticated, shared or tamper-evident policy state.
- Synthetic verification and sampled adaptive probes are not exhaustive security assurance. Review verdicts do not execute or create an approval queue.

See [architecture](docs/architecture.md) and [safe deployment](docs/deployment.md) for the trust model and exposure checklist.

## Reporting an issue

Please report suspected vulnerabilities privately using GitHub's **Security → Report a vulnerability** option if available for this repository. If private reporting is unavailable, contact the maintainer privately before posting details publicly. Include the affected revision, expected versus observed behavior, minimal synthetic reproduction, and potential impact. Avoid publishing credentials, private connector URLs, sensitive audit logs or exploit details in public issues.

Do not run disruptive tests against a hosted demo, probe unrelated repositories or services, or attempt to access other visitors' data. Reproduce findings locally with synthetic fixtures where possible.

This is a prototype; there is no formal disclosure SLA or guaranteed support for older versions.
