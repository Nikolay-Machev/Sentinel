# Deploy Sentinel on Fly.io Sprites

[Back to Sentinel](../README.md) · [Security model](../SECURITY.md) · [Policy guide](policy-guide.md)

Sentinel uses an existing Sprite, a single HTTP service and a read-only Custom API connector. It does not require a separate Fly Machine, database, or paid inference service. Sprite hosting is metered, so inspect your actual credits, storage and usage before leaving a demo accessible.

## Private operator setup

Private mode now fails startup unless an operator token and a valid origin are configured. This is application-level authentication, independent of Fly.io's private endpoint protection. Keep that infrastructure protection enabled as a second boundary.

### Local or Sprite-console use (no public listener)

From a trusted terminal or the Sprite console, clone the repository and install dependencies as in the [local quick start](../README.md#quick-start). Generate a unique token per deployment (32 random bytes encoded as URL-safe text). Do not share the token in chat, commit it, use a predictable value, or put it in a URL. Use a deployment secret store or a protected service environment; environment variables are not automatically loaded from `.env.example`.

```bash
export SENTINEL_PUBLIC_DEMO=0
export SENTINEL_PRIVATE_ORIGIN=http://127.0.0.1:8080
export SENTINEL_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
.venv/bin/uvicorn sentinel.api:app --host 127.0.0.1 --port 8080 --workers 1 --no-proxy-headers
```

Use the browser sign-in page from your local machine, or the authenticated API from inside the Sprite (replace the port if needed):

```bash
curl -fsS -X POST http://127.0.0.1:8080/assess \
  -H "Authorization: Bearer $SENTINEL_ADMIN_TOKEN" \
  -H "Content-Type: application/json" -d '{}'
```

Export the configured token in the API client's trusted shell as well. A plain HTTP origin must use a loopback hostname/address and requests must come from an actual loopback client; never proxy that HTTP-only setup to other machines.

### Remote private HTTPS access

Set `SENTINEL_PRIVATE_ORIGIN` to the exact browser-visible HTTPS origin, including any non-default port (no path, credentials or query). Keep the Sprite endpoint private. Either terminate HTTPS at Sentinel with a valid certificate or use a trusted TLS-terminating ingress that preserves the original Host header and provides a verified HTTPS scheme to the ASGI server. With Uvicorn behind a known proxy, configure `--proxy-headers --forwarded-allow-ips` to the **specific trusted ingress addresses** and prevent direct/untrusted access to the upstream listener. Never trust arbitrary forwarded headers or set the trusted list to `*`. Sentinel rejects inconsistent origin/transport rather than guessing from untrusted headers. If your Sprite ingress cannot be configured or verified this way, use the Sprite-console loopback workflow above for private assessments; the public demo has its own configuration.

Set `SENTINEL_AUDIT_PATH` to a writable, access-restricted private path (default `data/audit.jsonl`). Run one worker; sessions and login attempt limits are held in that process.

### Operator sessions

- Every private route, including live tool execution, audit, report and policy endpoints, requires the deployment token in an Authorization Bearer header or an authenticated browser session. Only the minimal `GET /health` and the sign-in page/assets are anonymous.
- The token is not sent back to the browser or saved in localStorage. HTTPS uses an opaque Secure/HttpOnly/SameSite=Strict host-only session cookie; the explicit loopback HTTP mode uses a separate local cookie. Sessions expire after one hour, are bounded to eight, and are revoked on sign-out or service restart. Replace the configured token and restart to rotate credentials.
- Login is limited to ten attempts per minute per process, with an exact-Origin and JSON-body requirement. Browser mutations require the expected Origin; Bearer clients need no Origin but an incorrect one is rejected. Failed authentication returns no private evidence.
- The authenticated OpenAPI JSON is available at `/openapi.json`, but CDN-based API explorers are disabled to avoid loading third-party scripts into the operator origin.
- This is a single-operator prototype: anyone with the shared operator token has the same privileges. It does not implement workload authentication, separate roles, organization isolation, or durable session state. Browser-local configuration remains on the device after sign-out; use synthetic inputs and a dedicated browser profile.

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

Remove both the GitHub gateway URL and the operator token/private origin from the public service environment as defense in depth. Run a single worker, with no background polling, using the existing service. **While the Sprite URL is still private**, confirm `GET /health` reports `mode: public-demo`, the snapshot is visible, two independent browser sessions start with empty audit histories, a GitHub lab test never executes, and `/evaluate`, `/docs` and `/auth/login` are unavailable. Only then consider enabling the public URL, after checking credits and hosting usage limits. Do not switch back to private operator mode while the public URL is enabled.

## Operating limits

- Anonymous sessions use unpredictable, Secure/HttpOnly/SameSite=Strict cookies. HTTPS is required. Sessions expire after inactivity or eviction, with at most 16 retained sessions and 50 events per session. A service restart clears sessions.
- Maximum request body: 64 KiB. Maximum POST rate: 12 per session and 40 shared per minute. Report/audit reads are limited to 30 per session and 120 shared per minute. Excess requests receive HTTP 429. These are single-process application limits, not a DDoS defense or a guaranteed spending cap.
- No public legacy evaluation endpoint, API explorer, remote adapter execution, or private audit/report retrieval. User profiles remain browser-local and are validated per request. Use synthetic input only.
- This design requires no paid inference, additional databases, or extra infrastructure. Hosting itself is metered: idle behavior, public traffic and available credits still matter. Check Fly.io billing settings before publication.

## Submission and shutdown checklist

- Verify the exact deployed commit and connector read in authenticated private mode; confirm anonymous requests to private endpoints fail.
- Inspect the sanitized public snapshot; never publish the private assessment report or audit file.
- Verify the public-mode isolation and request limits before enabling the public URL.
- Confirm the URL opens for an anonymous browser, if you choose to publish it.
- Monitor credits and usage. Disable public access and suspend the Sprite when it is no longer needed. Rate limits and inactivity do not guarantee a zero bill.

See Fly.io's [Sprite setup instructions](https://fly.io/sprites/agent-ready.md) for current CLI setup. The application deliberately does not provision or manage infrastructure.
