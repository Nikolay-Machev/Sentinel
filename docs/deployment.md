# Deploy Sentinel on Fly.io Sprites

[Back to Sentinel](../README.md) · [Security model](../SECURITY.md) · [Policy guide](policy-guide.md)

Sentinel uses an existing Sprite, a single HTTP service and a read-only Custom API connector. It does not require a separate Fly Machine, database, or paid inference service. Sprite hosting is metered, so inspect your actual credits, storage and usage before leaving a demo accessible.

## Private operator setup

From the Sprite console, clone the repository and set up the Python environment as described in the [local quick start](../README.md#quick-start). Keep the Sprite URL private while installing or configuring the service.

Configure the service to run from the repository directory with its virtual environment, a single worker and a listener on port 8080 (or the port selected for your Sprite HTTP service):

```bash
.venv/bin/uvicorn sentinel.api:app --host 0.0.0.0 --port 8080 --workers 1
```

Set environment variables in the service configuration or export them in the shell before starting the app. `.env.example` is an example, not automatically loaded by Sentinel. Set `SENTINEL_AUDIT_PATH` to a writable private path. The default is `data/audit.jsonl`.

## Fly.io Sprites connector

Create a Custom API connector for `https://api.github.com` with a fine-grained, read-only GitHub token, and grant access only to the intended Sprite. The gateway attaches authentication; never put your GitHub token in the application or repository.

Discover the connector from the Sprite (or use the dashboard's API Usage snippet) and set `SENTINEL_GITHUB_GATEWAY_URL` to its gateway base URL, of the form `http://sprite.internal/v1/gateway/custom_api/CONNECTOR_ID`. Then start the app privately. Open **Policy lab** and evaluate **Live GitHub read**. It reads only the public `Nikolay-Machev/Sentinel` repository's metadata and blocks if the connector is unavailable. The URL is deployment configuration and must not be supplied by an API caller.

The other demo scenarios continue to work locally without a connector.

## Public Hackmas demo

Public-demo mode is separate from the private operator mode. The same security engine runs user-configurable simulations, but no visitor may invoke a real connector. The two fixed synthetic adapters may still execute; their content is fabricated for the demo. Reports explicitly show skipped live checks and partial coverage. The Overview displays a timestamped, sanitized snapshot of a genuine operator-run connector assessment rather than pretending that visitor interactions are live.

## Safe deployment sequence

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

## Operating limits

- Anonymous sessions use unpredictable, Secure/HttpOnly/SameSite=Strict cookies. HTTPS is required. Sessions expire after inactivity or eviction, with at most 16 retained sessions and 50 events per session. A service restart clears sessions.
- Maximum request body: 64 KiB. Maximum POST rate: 12 per session and 40 shared per minute. Report/audit reads are limited to 30 per session and 120 shared per minute. Excess requests receive HTTP 429. These are single-process application limits, not a DDoS defense or a guaranteed spending cap.
- No public legacy evaluation endpoint, API explorer, remote adapter execution, or private audit/report retrieval. User profiles remain browser-local and are validated per request. Use synthetic input only.
- This design requires no paid inference, additional databases, or extra infrastructure. Hosting itself is metered: idle behavior, public traffic and available credits still matter. Check Fly.io billing settings before publication.

## Submission and shutdown checklist

- Verify the exact deployed commit and connector read in private mode.
- Inspect the sanitized public snapshot; never publish the private assessment report or audit file.
- Verify the public-mode isolation and request limits before enabling the public URL.
- Confirm the URL opens for an anonymous browser, if you choose to publish it.
- Monitor credits and usage. Disable public access and suspend the Sprite when it is no longer needed. Rate limits and inactivity do not guarantee a zero bill.

See Fly.io's [Sprite setup instructions](https://fly.io/sprites/agent-ready.md) for current CLI setup. The application deliberately does not provision or manage infrastructure.
