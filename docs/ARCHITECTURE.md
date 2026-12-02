# Architecture

## Shape

Hexagonal. `credence-protocol` is pure (no I/O, no clock, no randomness except key generation). `credence-server`'s
`domain` package depends on small ports (`Gateway`, `Vault`, `Clock`) and never on HTTP. `http` adapts requests to domain
calls and domain errors to typed responses. `App` is the only place that wires concrete classes.

```
 agent / SDK ──HTTP──▶ HttpAdapter ─▶ Router ─▶ Api (auth, rate limit, idempotency, metrics)
                                                  │
                                                  ▼
                                 CheckoutService ──▶ RiskEngine ─▶ Evidence (hash chain)
                                   │   │   │
                  MandateVerifier ◀┘   │   └──▶ SpendLedger (replay + budgets)
                                       ▼
                         ResilientGateway(CircuitBreaker) ─▶ Gateway (SandboxGateway)
                                       │
                                  Vault (AES-GCM sealed PANs, single-use tokens)
 Webhooks outbox ◀── events ── CheckoutService          Reporting ◀── Evidence
```

Concurrency: `com.sun.net.httpserver` on virtual threads. Blocking inside `synchronized` pins a carrier thread in
Java 21, so shared state uses `ReentrantLock` and concurrent maps; nothing blocks while holding a monitor.

## Checkout state machine

Internal states: `OPEN → COMPLETING → COMPLETED`, plus `CANCELED`. Clients see the public statuses `not_ready_for_payment`,
`ready_for_payment`, `completed`, `canceled` and `expired` (expiry is derived from the clock). `COMPLETING` is internal and
shows as `ready_for_payment`; it exists so that a crash, timeout or duplicate request between "we told the PSP" and
"we recorded the result" is a recoverable state rather than a guess. A risk decision of *review* authorizes the payment but does not capture it; the order waits for a human, and
`POST /checkout_sessions/{id}/review` (admin) approves or rejects it.

## Exactly-once charging

The hardest property, and the one most worth reviewing.

1. `complete` takes a **per-session lock** and moves the session to `completing`. A second concurrent call sees
   `COMPLETING` and gets `409 complete_in_progress` instead of a second charge (`idempotency_in_flight` is the separate
   409 for a repeated `Idempotency-Key` whose first request is still running).
2. The PSP call uses an **idempotency key derived from session id and token hash**. Including the token hash matters: a
   key based only on the session would replay a *decline for card A* to a retry with card B.
3. Order of effects: **authorize → reserve stock → capture**. Capturing before reserving stock charged customers for
   out-of-stock items (found by a test); now a failed reservation voids the authorization.
4. If the PSP outcome is **unknown** (timeout), the session stays `completing` and **pins the token**. A retry must
   present the same token and reuses the same PSP key, so the PSP, not Credence, decides whether it was charged.
5. If a void fails, `orphan_authorizations_total` increments. It must be zero; see OPERATIONS for the reconciliation job
   that this implies (the job itself is not implemented).

Verified by: a 16-thread race test, a mutation that removes the in-flight guard (test fails), and repeated runs.
Not verified: behaviour across multiple server instances (state is in memory, so there is only one).

## Evidence and reporting

Each merchant has its own hash chain: `hash = SHA-256(prev_hash || canonical(entry))`. Verification walks the chain;
altering or removing an entry breaks every later hash. (A global chain was an earlier design; it leaked ordering across
tenants and made verification cross-tenant, so it was split.) This is tamper-*evident*, not tamper-*proof*: someone who
can rewrite the whole in-memory chain can recompute it. Production use would anchor the head hash externally.

Reports are computed from the chain, in basis points and minor units, never floating point.

## Errors

Every error is `{type, code, message, param?}` plus a `Request-Id` header. `type` is a small stable set
(`invalid_request`, `authentication_error`, `rate_limit_exceeded`, `processing_error`, ...), `code` is machine-readable,
`param` is a JSON path for validation errors. Validation is strict: unknown fields, duplicate keys, floats where
integers are required, and oversize bodies are rejected with specific codes.
