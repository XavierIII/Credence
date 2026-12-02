# Threat model

Scope: the Credence server and SDK in production-like use. Assets: card data, the right to spend, price integrity,
the evidence log, merchant API keys.

| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| 1 | Agent spends more than the user authorized | Mandates with fail-closed constraints; amount equals checkout total; cumulative budget in `SpendLedger` | Constraint vocabulary is small; ledger is in memory |
| 2 | Replay of a mandate or a payment token | Nonce ledger; single-use tokens; `sd_hash` binding; freshness window | Ledger lost on restart, so replays across a restart are possible within the mandate's life |
| 3 | Cart changed after the user signed | Closed mandate commits to the checkout hash; verifier hashes the *current* checkout | None known |
| 4 | Algorithm confusion / forged JWS | ES256 fixed by verifier; `crit` rejected; JWK must be on-curve P-256 and contain no `d` | None known |
| 5 | Double charge | See ARCHITECTURE; per-session lock, PSP idempotency key, pinned token on unknown outcomes | Single instance only |
| 6 | Card data exposure | AES-GCM sealing; redacted `toString`; log redaction; never in evidence | Vault key is an env var, not an HSM/KMS; in-memory heap holds plaintext briefly |
| 7 | Enumeration of sessions across tenants | Every lookup is scoped to the caller's merchant; wrong tenant returns 404 | None known |
| 8 | Webhook SSRF | https only (http loopback in sandbox only), no userinfo, private/link-local/metadata IP literals refused at registration; hostnames re-resolved and every address checked at delivery; redirects disabled | DNS-rebinding window narrowed, **not closed**: the JDK client resolves again when it connects, so the checked address and the connected address can differ |
| 9 | Forged webhooks | HMAC-SHA256 over `timestamp.body`, constant-time compare, tolerance window, secret rotation supported | Receiver must dedupe by event id (at-least-once delivery) |
| 10 | Request tampering / key theft | Optional HMAC request signing per identity; strict identities require it | Keys are bearer secrets; no mTLS |
| 11 | Rate-limit evasion | Token bucket per authenticated identity (per remote IP before authentication) | `X-Forwarded-For` is **not** trusted, so behind a proxy all clients share the proxy IP bucket |
| 12 | Resource exhaustion | 1 MiB body cap (413), depth/size limits in the JSON parser, rate limits, virtual threads | No connection-level limits; put a proxy in front |
| 13 | Rule evasion against the risk engine | Agents get a generic decline, never the rule that fired; rules named only in evidence | A patient attacker can still probe thresholds |
| 14 | Evidence tampering | Per-merchant hash chain, verifiable | Whole-chain rewrite undetectable without external anchoring |
| 15 | Merchant key compromise or rotation | Key published at `/.well-known/ucp` | Regenerated at each start, so verifiers that cached the old key fail; no rotation story |
| 16 | Trusted user keys are global | n/a | One tenant can register a key that another tenant's mandates then trust. Should be per tenant |

Out of scope: PCI DSS scoping, physical security, real card-network behavior, legal liability allocation between user,
agent, merchant and issuer (which the protocols leave to the ecosystem).
