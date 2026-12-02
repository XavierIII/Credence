# Credence

A reference implementation of the **trust and checkout layer for agentic commerce**: the APIs a merchant
exposes so that AI agents can build carts and pay on a user's behalf, with delegated authority, verifiable
user intent, risk scoring, tamper-evident evidence, and reporting. Java 21, no third-party runtime dependencies.

It is a portfolio project, not a payment product. See [What is real and what is modeled](#what-is-real-and-what-is-modeled) before relying on any part of it.

## Try it (about a minute)

```bash
./build.sh test     # 124 tests across 4 modules
./build.sh demo     # onboard a sandbox tenant, make two purchases, show a decline, print time-to-first-transaction
```

Needs JDK 21 and bash. `./build.sh` uses plain `javac` (warnings are errors) and a small JUnit-5-compatible test shim,
so there is no Maven or Gradle step and no network access during the build.

Sample `demo` output from the development container (in-process sandbox, so this bounds SDK and server overhead only):

```
  onboard              133 ms
  create_checkout       50 ms
  update_checkout      115 ms
  delegate_payment      55 ms
  complete_checkout     60 ms
order ord_... confirmed  total=5900 usd
time_to_first_transaction_ms=772
```

Run the server alone: `java -cp build/... dev.credence.server.App` (see [docs/OPERATIONS.md](docs/OPERATIONS.md)).

## What it does

| Area | What is here |
|---|---|
| **Checkout API** (ACP-style) | create / get / update / complete / cancel sessions, strict validation, integer minor units, totals invariants checked on every response |
| **Delegated payment** | card data accepted once, sealed (AES-GCM) in a vault, returned as a single-use, amount- and merchant-scoped token with expiry |
| **Verifiable intent** (AP2-style) | user-signed *open* mandates with constraints, agent-signed *closed* mandates bound by `sd_hash`; ES256 only, fail-closed constraints, replay and cumulative-budget ledger |
| **Merchant authorization** (UCP-style) | `/.well-known/ucp` profile, detached JWS over the canonical checkout so an agent can prove the price it was shown |
| **Machine payments** (MPP-style) | HTTP 402 `Payment` challenge, HMAC-bound stateless challenge, single use, receipt header, problem+json |
| **Exactly-once charging** | `COMPLETING` state, per-session lock, PSP idempotency key including the token hash, authorize → reserve stock → capture, unknown-outcome pinning |
| **Risk** | deterministic additive rules, every contributing rule named in the evidence; review queue with approve/reject |
| **Evidence & reporting** | per-merchant hash-chained evidence log; reports in basis points (approval rate, decline mix, mandate-backed share) |
| **Webhooks** | HMAC-signed, timestamped, outbox with exponential backoff and dead-lettering, SSRF policy on endpoints |
| **Platform** | `Idempotency-Key` semantics, token-bucket rate limits, circuit breaker around the PSP, Prometheus metrics (route-template labels), structured logs with redaction, request signing, graceful drain |
| **Developer experience** | typed Java SDK (retries that reuse idempotency keys, `Retry-After`, typed errors), `AgentWallet` for mandates, webhook verifier, one-call sandbox onboarding, magic test cards, runnable quickstart |

Magic test cards (sandbox only): `4242424242424242` approved, `4000000000000002` declined, `4000000000009995` insufficient
funds, `4000000000000069` expired, `4000000000003220` needs 3-D Secure, `4000000000000341` times out *after* succeeding
(exercises exactly-once recovery), `4000000000000259` simulates a PSP outage.

## Layout

```
credence-protocol/   wire models, strict JSON + JCS canonicalization, signing, JOSE/SD-JWT, mandates (50 tests)
credence-server/     domain + HTTP adapter, ports and adapters, composition root App (61 tests)
credence-sdk/        merchant/agent-facing Java client, wallet, webhook verifier (12 tests)
credence-examples/   Quickstart with per-step timing (1 test)
docs/                architecture, protocols, threat model, operations, ADRs, OpenAPI
```

Module dependencies are enforced by `build.sh` (the SDK compiles against `credence-protocol` only; it does not see server code).

## What is real and what is modeled

**Implemented and tested here:** everything in the table above, against an in-memory sandbox.

**Modeled, not compatible with the real thing.** The protocols are moving targets and I implemented the *ideas*, not byte-exact wire formats:

- **AP2**: the open/closed mandate structure, SD-JWT-style chaining with `sd_hash`, and constraint semantics follow the published design. Claim names, constraint vocabulary and canonicalization are simplified; this will **not** interoperate with the AP2 reference implementation without work.
- **UCP**: the profile document and the `ap2.merchant_authorization` idea are illustrative, not schema-validated against the spec.
- **ACP**: field names follow the published checkout and delegated-payment specs closely, but I did not run them against OpenAI's or Stripe's validators.
- **MPP**: a single `credence` payment method with integer minor units; not the full draft.
- **Agentic tokens / network tokenization**: the vault produces opaque single-use tokens. There is no card-network integration.

**Not implemented:** a real PSP or card networks (the gateway is a deterministic sandbox); durable storage (everything is
in memory: sessions, vault, evidence, outbox, ledgers are lost on restart); TLS termination; multi-instance coordination;
real 3-D Secure; a Maven/Gradle build (`build.sh` is the only verified build path).

**Known gaps** are listed with severity in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). The important ones: webhook
SSRF protection narrows but does not close the DNS-rebinding window; trusted user keys are global rather than per tenant;
`X-Forwarded-For` is not trusted; the merchant signing key is regenerated on each start.

Business declines return HTTP 200 with an error message in the session (the ACP convention); transport and validation
problems return 4xx/5xx with a typed error body.

## Docs

- [ARCHITECTURE](docs/ARCHITECTURE.md) – structure, state machine, the exactly-once design
- [PROTOCOLS](docs/PROTOCOLS.md) – how each protocol is mapped, and where it deviates
- [THREAT_MODEL](docs/THREAT_MODEL.md) – assets, attackers, mitigations, residual risk
- [OPERATIONS](docs/OPERATIONS.md) – config, metrics, alerts, runbooks, production-readiness checklist
- [ADRs](docs/adr/) – decisions and trade-offs
- [openapi.yaml](docs/openapi.yaml) – the HTTP contract

## Sources

- [Agentic Commerce Protocol (repo)](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol)
- [OpenAI: ACP checkout spec](https://developers.openai.com/commerce/specs/checkout.md) and [delegated payment spec](https://developers.openai.com/commerce/specs/payment.md)
- [Stripe: ACP](https://docs.stripe.com/agentic-commerce/protocols/acp) and [UCP](https://docs.stripe.com/agentic-commerce/protocols/ucp)
- [AP2 (repo)](https://github.com/google-agentic-commerce/AP2), [checkout mandate](https://ap2-protocol.org/ap2/checkout_mandate/index.md), [payment mandate](https://ap2-protocol.org/ap2/payment_mandate/)
- [Universal Commerce Protocol (repo)](https://github.com/universal-commerce-protocol/ucp), [overview](https://ucp.dev/latest/specification/overview/), [AP2 mandates extension](https://ucp.dev/latest/specification/payment/extensions/ap2-mandates/)
- [Machine Payments Protocol specs](https://github.com/tempoxyz/mpp-specs) and the [IETF `Payment` auth draft](https://www.ietf.org/archive/id/draft-httpauth-payment-01.html)
- [FIDO Alliance: AP2 and verifiable intent](https://www.fidoalliance.org/building-the-trust-layer-for-agentic-payments-with-ap2-and-verifiable-intent/)
