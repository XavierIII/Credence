# Protocol mapping

For each protocol: what the real thing is for, what Credence implements, and where it deviates.
"Deviates" means a real integration needs work.

## ACP (checkout + delegated payment)
- **Implemented:** `POST /checkout_sessions`, `GET/POST /checkout_sessions/{id}`, `/complete`, `/cancel`,
  `POST /agentic_commerce/delegate_payment`; line items, totals, fulfillment options (shipping/digital), messages,
  links, order; delegated payment `allowance` (max amount, currency, session, merchant, expiry) and `risk_signals`.
- **Beyond the spec, deliberately:** totals invariants checked on both request and response; token bound to session,
  merchant and amount; PAN never logged or returned (redacted `toString`).
- **Deviates:** not validated against the official schemas; header set (`API-Version`, etc.) is minimal.

## AP2-style mandates
- **Model:** the user signs an *open* mandate (constraints + the agent's public key). The agent later signs a
  *closed* mandate committing to a specific checkout hash and payment amount. The closed mandate sits in the SD-JWT
  key-binding slot and carries `sd_hash` of the open mandate, so it cannot be replayed against another one.
- **Verifier checks:** issuer trusted; agent key from `cnf.jwk` verifies the closed mandate; `sd_hash` matches;
  audience; freshness and skew; checkout hash equals the *current* checkout; payee; token hash; amount and currency
  equal the total; every constraint holds. Unknown constraint types **fail closed**. Algorithm is fixed to ES256 by
  the verifier; `none`/`HS256` headers are rejected.
- **Ledger:** nonces (replay) and cumulative budgets are tracked outside the stateless verifier, in `SpendLedger`.
- **Deviates:** claim names, constraint vocabulary and canonical form are simplified. Not byte-compatible with the AP2
  reference. Trusted user keys are registered with `PUT /v1/trusted_user_keys` instead of resolved through a credentials
  provider or wallet attestation.

## UCP-style discovery and merchant authorization
- `GET /.well-known/ucp` advertises endpoints, the payment handler and signing keys.
- Every checkout response carries `ap2.merchant_authorization`: a detached JWS (`header..signature`) over the JCS
  canonical checkout. `CredenceClient.verifyMerchantAuthorization` recomputes and verifies it. Tests show that
  changing a total breaks it and that a missing field is reported as malformed rather than valid.
- **Deviates:** profile shape is illustrative. The merchant key is generated at startup (see THREAT_MODEL).

## MPP-style machine payments
- `GET /mpp/market-snapshot` returns `402` with a `WWW-Authenticate: Payment` challenge. The challenge id is an HMAC
  over its parameters, so the server stores nothing. The client pays and retries with `Authorization: Payment ...`; the
  credential is single use; success returns `Payment-Receipt`. Errors are `application/problem+json`.
- **Deviates:** one method (`credence`), integer minor units, no real settlement.

## Agentic tokens
The vault issues opaque, single-use tokens scoped to session, merchant, amount and expiry. This models the *contract*
(a credential an agent can hold without holding a PAN). It is not network tokenization and has no cryptogram.
