# Operations and production readiness

## Configuration (environment)

| Variable | Default | Notes |
|---|---|---|
| `CREDENCE_ENV` | `sandbox` | `production` requires the two secrets below and disables loopback webhooks and open onboarding |
| `CREDENCE_PORT` | `8080` | |
| `CREDENCE_VAULT_KEY` | random in sandbox | ≥32 bytes, required in production. Losing it makes sealed cards unreadable |
| `CREDENCE_MPP_SECRET` | random in sandbox | ≥32 bytes, required in production |
| `CREDENCE_MERCHANT_ID` / `CREDENCE_AUDIENCE` | `m_sandbox` / `credence-merchant` | audience mandates must be addressed to |
| `CREDENCE_REVIEW_THRESHOLD` / `CREDENCE_HARD_LIMIT` | `20000` / `500000` | minor units; above review → human review, above hard limit → deny |
| `CREDENCE_RATE_BURST` / `CREDENCE_RATE_PER_SECOND` | `50` / `25` | per identity |

## Endpoints for operators
`/healthz` (liveness), `/readyz` (returns 503 while draining; a shutdown hook starts the drain), `/metrics` (Prometheus text; admin-only outside sandbox).

## Metrics worth alerting on

| Metric | Alert |
|---|---|
| `orphan_authorizations_total` | **Page on any increase.** A card hold was left in place |
| `checkout_completed_total{result="declined"}` ratio | Sudden rise: PSP trouble or card testing |
| `gateway_calls_total` by result | Rising errors/timeouts. The breaker opens on repeated failures, but there is **no breaker-state gauge yet** (gap) |
| `http_requests_total` with 5xx status, by route template | > 1% for 5 min |
| `webhook_deliveries_total{result="dead"}` | Any increase: investigate the receiver |
| `http_request_seconds`, `gateway_call_seconds` | Alert on p99 from your own baseline; none was measured under load here |
| `time_to_first_transaction_seconds` | Tracks the developer-experience goal in sandbox |

Route labels use the route *template* (`/checkout_sessions/{id}`), never the raw path, to keep cardinality bounded.

## Runbooks

**Unknown PSP outcome (sessions stuck in `completing`).** Expected on timeouts. The retry path reuses the same PSP
idempotency key, so clients retrying the same token resolve it. If the client is gone, look up the PSP transaction by
the key (session id + token hash) before canceling anything.

**`orphan_authorizations_total` increased.** An authorization could not be voided. Find the session in evidence
(`payment_authorized` without `payment_captured` or `payment_voided`), void at the PSP by idempotency key. A scheduled
reconciliation job should do this automatically. **That job is not implemented; this is a required follow-up before
real use.**

**Webhook backlog or dead letters.** Check `GET /v1/webhook_events`; the receiver's endpoint is failing or being
refused by the SSRF policy. Deliveries retry with exponential backoff and then dead-letter.

**Rotating the vault key.** Not supported (single key, no key id on sealed values). Add a key id and dual-read before rotating.

## Production-readiness checklist

Done: typed errors, request ids, structured logs with redaction, metrics, health/readiness, graceful drain, rate limits,
circuit breaker, idempotency, strict input validation, secrets required in production, tests for concurrency.

**Not done, and blocking real use:**
- [ ] Durable storage for sessions, vault, ledger, evidence and webhook outbox (all in memory today)
- [ ] Real PSP adapter; the `Gateway` port is the seam
- [ ] Reconciliation job for orphaned authorizations and stuck `completing` sessions
- [ ] KMS/HSM-backed vault key and merchant signing key with rotation; stable merchant key across restarts
- [ ] Per-tenant trusted user keys; close the webhook DNS-rebinding window by pinning the connection to the validated IP
- [ ] Load and soak testing (none done; no throughput or latency numbers are claimed)
- [ ] TLS/mTLS, trusted-proxy handling for client IPs
- [ ] Multi-instance design (distributed locks or a single-writer per session)
- [ ] Maven/Gradle build and dependency/SCA scanning (the code has no runtime dependencies, but the build is `build.sh` only)
