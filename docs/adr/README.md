# Architecture decision records

## 1. Zero runtime dependencies
**Decision:** use the JDK only (`com.sun.net.httpserver`, `java.net.http`, JCA).
**Why:** small supply-chain surface for code that handles payment credentials; the whole stack is reviewable.
**Cost:** hand-written JSON, JWS and routing. These are small and heavily tested, but a production team would likely
prefer audited libraries for JOSE and JSON. Easy to swap: both sit behind small classes.

## 2. Own the JSON parser
**Decision:** a strict parser (rejects duplicate keys, floats for integer fields, lone surrogates, deep nesting).
**Why:** signatures and hashes are computed over JSON. Parser leniency (duplicate keys, number coercion) is a classic
way to make two parties sign different things. Canonicalization follows RFC 8785 (JCS).

## 3. Integer minor units everywhere
**Why:** no floating point in money, reports in basis points. A float in an amount field is a validation error.

## 4. Business declines are HTTP 200 with a message
**Why:** follows ACP; the transport worked and the session is still valid, so the agent can recover (new card).
**Cost:** clients must inspect `messages`. The SDK exposes them; HTTP 4xx/5xx are for transport and contract errors.

## 5. A `COMPLETING` state instead of a transaction
**Why:** the PSP call cannot be inside a database transaction. An explicit state with idempotency keys makes failure
modes enumerable. See ARCHITECTURE.

## 6. Stateless MPP challenges
**Why:** the challenge id is an HMAC of its parameters, so no challenge store is needed and horizontal scaling is easier.
**Cost:** single use still needs a (small) spent-credential set.

## 7. Per-merchant evidence chains
Replaced a global chain. Tenant isolation and independent verification outweigh the global ordering guarantee.

## 8. In-memory state
**Why:** keeps the sandbox instant (time-to-first-transaction is a goal) and the code focused on protocol and
correctness. **Cost:** nothing survives a restart; see the production checklist. Each store is behind a class boundary
so persistence can be added without touching the domain flow.

## 9. Reference implementation, not a spec-conformant one
The agentic-commerce specs are changing. Credence implements the ideas and invariants and says plainly where it is not
wire-compatible, rather than claiming conformance it has not tested.
