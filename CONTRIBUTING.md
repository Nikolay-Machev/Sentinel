# Contributing to Sentinel

Thanks for helping improve the agent security gateway. The project is currently a Hackmas prototype and an exploration of a broader AI security control plane.

## Development setup

Follow the [quick start](README.md#quick-start), then run:

```bash
python -m pytest -q
node --test tests/test_versions.cjs
```

Python 3.12 and Node.js 22 match the GitHub Actions workflow. The tests use synthetic fixtures or mocked connector responses and need no live credentials.

## Changes

- Open a focused pull request against `main` with a clear description and regression tests.
- Preserve the trusted permission ceiling, default-deny behavior and no-execution invariant for Block, Review and simulations.
- Keep the policy oracle independent of observed gateway decisions.
- Treat caller-provided profiles, agent IDs, rules and evidence as untrusted input.
- Test malformed input, policy boundaries and public/private isolation for changes that affect them.
- Keep the dashboard and documentation consistent with actual API behavior; distinguish implementation from roadmap.
- Do not commit credentials, real connector URLs, local audit data, private reports or personal information.

For documentation changes, verify examples, file links and terminology. For potentially sensitive vulnerabilities, follow the [security reporting guidance](SECURITY.md).
