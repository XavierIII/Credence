package dev.credence.server.domain;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.mandate.Jose;
import dev.credence.protocol.mandate.MandateVerifier;
import dev.credence.protocol.sign.Signing;
import dev.credence.server.domain.Identities.Identity;
import dev.credence.server.domain.Identities.Kind;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Ids;
import dev.credence.server.platform.Log;
import dev.credence.server.platform.Metrics;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The checkout state machine.
 *
 * <pre>
 *   OPEN ──complete──▶ COMPLETING ──approved──▶ COMPLETED ──review reject──▶ (order canceled)
 *     ▲                    │  │
 *     │◀──── declined ─────┘  └── unknown outcome: stays COMPLETING, retry reuses the same gateway idempotency key
 *     └─ cancel / expiry ──▶ CANCELED
 * </pre>
 *
 * <p>COMPLETING is internal: clients see {@code ready_for_payment}. The state exists so that the gateway call can be made
 * <em>outside</em> the session lock (no lock held across network I/O) while a concurrent {@code complete} gets a 409 instead of
 * a second charge. Exactly-once rests on two things working together: this state guard for concurrency, and a stable gateway
 * idempotency key ({@code chg_<session>}) for retries after an ambiguous result.
 */
public final class CheckoutService {
    private enum State { OPEN, COMPLETING, COMPLETED, CANCELED }

    private static final Duration SESSION_TTL = Duration.ofHours(1);

    private static final class S {
        final String id, merchantId, owner;
        final Instant created;
        Checkout.Buyer buyer;
        List<Checkout.Item> items;
        Checkout.Address address;
        String optionId;
        Checkout.AgentContext agent;
        State state = State.OPEN;
        boolean attemptInFlight;
        int declines;
        String authRef;
        boolean captured;
        Map<String, Long> stockHeld = Map.of();
        String mandateOpenId;
        String attemptTokenHash; // the payment token of the attempt whose outcome is pending or unknown
        Checkout.CheckoutSession snapshot;
        /** ReentrantLock, not synchronized: gateway calls happen while a session is being finalized, and blocking inside a monitor pins a virtual thread's carrier. */
        final java.util.concurrent.locks.ReentrantLock lock = new java.util.concurrent.locks.ReentrantLock();

        S(String id, String merchantId, String owner, Instant created) {
            this.id = id; this.merchantId = merchantId; this.owner = owner; this.created = created;
        }
    }

    private final Config cfg;
    private final Clock clock;
    private final java.util.function.Function<String, Catalog> catalogs;
    private final Vault vault;
    private final Gateway gateway;
    private final RiskEngine risk;
    private final Evidence evidence;
    private final SpendLedger ledger;
    private final Webhooks webhooks;
    private final Identities identities;
    private final Metrics metrics;
    private final Log log;
    private final MandateVerifier verifier;
    private final Map<String, PublicKey> trustedUsers = new ConcurrentHashMap<>();
    private final Map<String, S> sessions = new ConcurrentHashMap<>();

    public CheckoutService(Config cfg, Clock clock, java.util.function.Function<String, Catalog> catalogs, Vault vault, Gateway gateway, RiskEngine risk, Evidence evidence,
                           SpendLedger ledger, Webhooks webhooks, Identities identities, Metrics metrics, Log log) {
        this.cfg = cfg; this.clock = clock; this.catalogs = catalogs; this.vault = vault; this.gateway = gateway; this.risk = risk;
        this.evidence = evidence; this.ledger = ledger; this.webhooks = webhooks; this.identities = identities; this.metrics = metrics; this.log = log;
        this.verifier = new MandateVerifier(trustedUsers::get, cfg.audience(), Duration.ofMinutes(5), Duration.ofSeconds(30));
    }

    /** Registers a user wallet key the merchant trusts to sign open mandates. In production: an attested wallet registry. */
    public String trustUserKey(PublicKey key) {
        String kid = Jose.thumbprint(key);
        trustedUsers.put(kid, key);
        return kid;
    }

    // ================================================================== reads

    public Checkout.CheckoutSession get(Identity who, String id) {
        S s = access(who, id);
        s.lock.lock();
        try {
            expire(s, clock.instant());
            return render(s);
        } finally {
            s.lock.unlock();
        }
    }

    public List<Evidence.Entry> evidenceFor(Identity who, String id) {
        S s = access(who, id);
        return evidence.forSession(s.merchantId, s.id);
    }

    // ================================================================== writes

    public Checkout.CheckoutSession create(Identity who, Checkout.CreateRequest req) {
        requireKind(who, Kind.AGENT_PLATFORM);
        S s = new S(Ids.checkoutSession(), who.merchantId(), who.id(), clock.instant());
        s.buyer = req.buyer();
        s.items = req.items();
        s.address = req.fulfillmentAddress();
        s.agent = req.agent();
        Checkout.CheckoutSession v = Checkout.CheckoutSession.fromJson(dev.credence.protocol.json.JObj.of(price(s).toJson(), "$")); // never hand out a model that fails its own parser
        sessions.put(s.id, s);
        evidence.append(s.merchantId, s.id, "session_created", map("agent_id", agentId(s), "item_count", (long) s.items.size(),
                "total", v.totalAmount(), "currency", v.currency()));
        metrics.inc("checkout_sessions_total", "event", "created");
        s.lock.lock();
        try { return render(s); } finally {
            s.lock.unlock();
        }
    }

    public Checkout.CheckoutSession update(Identity who, String id, Checkout.UpdateRequest req) {
        requireKind(who, Kind.AGENT_PLATFORM);
        S s = access(who, id);
        s.lock.lock();
        try {
            expire(s, clock.instant());
            mutableOrThrow(s);
            if (req.buyer() != null) s.buyer = req.buyer();
            if (req.items() != null) s.items = req.items();
            if (req.fulfillmentAddress() != null) s.address = req.fulfillmentAddress();
            if (req.fulfillmentOptionId() != null) s.optionId = req.fulfillmentOptionId();
            price(s); // validates item ids before we answer
            return render(s);
        } finally {
            s.lock.unlock();
        }
    }

    public Checkout.CheckoutSession cancel(Identity who, String id) {
        requireKind(who, Kind.AGENT_PLATFORM);
        S s = access(who, id);
        s.lock.lock();
        try {
            expire(s, clock.instant());
            mutableOrThrow(s);
            s.state = State.CANCELED;
            evidence.append(s.merchantId, s.id, "session_canceled", map("reason", "agent_request"));
            metrics.inc("checkout_sessions_total", "event", "canceled");
            return render(s);
        } finally {
            s.lock.unlock();
        }
    }

    public Checkout.CheckoutSession complete(Identity who, String id, Checkout.CompleteRequest req) {
        requireKind(who, Kind.AGENT_PLATFORM);
        S s = access(who, id);
        Instant now = clock.instant();

        Checkout.CheckoutSession priced;
        Vault.Entry entry;
        MandateVerifier.Verified mv = null;
        RiskEngine.Decision decision;
        Gateway.AuthRequest authReq;

        // ---------------- phase 1, under the session lock: decide whether to charge. No network I/O here.
        s.lock.lock();
        try {
            expire(s, now);
            switch (s.state) {
                case COMPLETED -> { return s.snapshot; } // idempotent: completing a completed checkout returns the same order
                case CANCELED -> throw ApiException.methodNotAllowed("session_canceled", "checkout session is canceled or expired");
                case COMPLETING -> {
                    if (s.attemptInFlight) throw ApiException.conflict("complete_in_progress", "a payment attempt for this checkout is already in progress");
                }
                default -> { }
            }
            priced = price(s);
            Checkout.CheckoutSession live = render(s);
            if (!live.status().equals("ready_for_payment")) {
                throw ApiException.unprocessable("not_ready_for_payment", "checkout is not ready for payment; see messages on the session", "$");
            }
            long total = priced.totalAmount();
            String currency = priced.currency();

            if (!"credence".equals(req.paymentData().provider())) {
                throw ApiException.invalid("unsupported payment provider", "$.payment_data.provider");
            }
            String token = req.paymentData().token();
            String tokenHash = Signing.sha256B64url(token);
            if (s.state == State.COMPLETING && !tokenHash.equals(s.attemptTokenHash)) {
                // An earlier attempt may have charged. A different credential would be a different idempotency key, i.e. a second charge.
                throw ApiException.conflict("payment_outcome_pending", "an earlier payment attempt has an unknown outcome; retry with the same payment token to resolve it");
            }
            entry = vault.find(token, who.id())
                    .orElseThrow(() -> ApiException.unprocessable("payment_token_invalid", "unknown payment token", "$.payment_data.token"));
            String problem = vault.usabilityProblem(entry, s.id, s.merchantId, currency, total);
            if (problem != null) throw ApiException.unprocessable("payment_token_unusable", problem, "$.payment_data.token");

            Checkout.Ap2Request ap2 = req.ap2();
            boolean presented = ap2 != null && (ap2.checkoutMandate() != null || ap2.paymentMandate() != null);
            if (presented) {
                MandateVerifier.Outcome o = verifier.verify(ap2.checkoutMandate(), ap2.paymentMandate(), priced, s.merchantId, token, now);
                if (!o.ok()) return rejectMandate(s, live, o.failure().code(), o.failure().detail());
                mv = o.verified();
                if (!ledger.claimNonce(mv.nonceKey(), s.id) || !ledger.claimNonce(mv.paymentNonceKey(), s.id)) {
                    return rejectMandate(s, live, "mandate_replayed", "this mandate was already used for another checkout");
                }
                for (var b : mv.budgets()) {
                    if (!ledger.reserve(mv.openId(), s.id, total, b.max())) {
                        return rejectMandate(s, live, "mandate_constraint_violated", "cumulative budget in the mandate would be exceeded");
                    }
                }
                s.mandateOpenId = mv.openId();
                evidence.append(s.merchantId, s.id, "mandates_verified", map("open_id", mv.openId(), "user_kid", mv.userKid(), "agent_kid", mv.agentKid(),
                        "checkout_mandate_sha256", Signing.sha256B64url(ap2.checkoutMandate()), "payment_mandate_sha256", Signing.sha256B64url(ap2.paymentMandate()),
                        "amount", mv.amount(), "currency", mv.currency()));
                metrics.inc("mandates_total", "result", "verified");
            }

            decision = risk.assess(new RiskEngine.Input(agentId(s), total, mv != null, entry.riskSignals, s.declines), now);
            evidence.append(s.merchantId, s.id, "risk_assessed", map("action", decision.action().name(), "score", (long) decision.score(), "reasons", new ArrayList<Object>(decision.reasons())));
            metrics.inc("risk_decisions_total", "action", decision.action().name().toLowerCase());

            if (decision.action() == RiskEngine.Action.DENY) {
                releaseBudget(s);
                s.declines++;
                evidence.append(s.merchantId, s.id, "payment_declined", map("code", "risk_denied"));
                metrics.inc("checkout_completed_total", "result", "risk_denied");
                // The agent gets a generic decline: telling it which rule fired teaches it how to evade the rule.
                return withMessages(live, Checkout.ErrorMessage.of("payment_declined", "$.payment_data", "The payment could not be processed."));
            }

            s.state = State.COMPLETING;
            s.attemptInFlight = true;
            s.attemptTokenHash = tokenHash;
            // Always authorize only. Money moves (capture) after inventory is secured, so a lost stock race voids a hold instead of refunding a charge.
            authReq = new Gateway.AuthRequest("chg_" + s.id + "_" + tokenHash.substring(0, 16), vault.unseal(entry), total, currency, s.merchantId, false);
        } finally {
            s.lock.unlock();
        }

        // ---------------- phase 2, no lock held: talk to the PSP.
        Gateway.Result result;
        try {
            result = gateway.authorize(authReq);
        } catch (ApiException notAttempted) { // e.g. circuit open: the PSP was never called, so the checkout is untouched
            s.lock.lock();
        try {
                s.attemptInFlight = false;
                s.state = State.OPEN;
                releaseBudget(s);
            } finally {
            s.lock.unlock();
        }
            throw notAttempted;
        } catch (RuntimeException unexpected) {
            log.error("gateway_exception", "session_id", s.id, "error", unexpected.getClass().getSimpleName());
            result = Gateway.Result.unknown("unexpected gateway failure");
        }

        // ---------------- phase 3, under the lock: record what happened.
        s.lock.lock();
        try {
            s.attemptInFlight = false;
            switch (result.outcome()) {
                case APPROVED -> {
                    return finishApproved(s, who, priced, entry, decision, result, mv != null);
                }
                case DECLINED -> {
                    boolean revoked = vault.recordFailure(entry);
                    s.declines++;
                    s.state = State.OPEN;
                    s.attemptTokenHash = null;
                    releaseBudget(s);
                    evidence.append(s.merchantId, s.id, "payment_declined", map("code", String.valueOf(result.code()), "token_revoked", revoked));
                    metrics.inc("checkout_completed_total", "result", "declined");
                    String code = "authentication_required".equals(result.code()) ? "requires_3ds" : "payment_declined";
                    return withMessages(render(s), Checkout.ErrorMessage.of(code, "$.payment_data", result.message()));
                }
                default -> {
                    evidence.append(s.merchantId, s.id, "payment_unknown", map("detail", String.valueOf(result.message())));
                    metrics.inc("checkout_completed_total", "result", "unknown");
                    log.warn("payment_outcome_unknown", "session_id", s.id);
                    throw ApiException.unavailable("the payment outcome is not yet known; retry the same request to resolve it", 2);
                }
            }
        } finally {
            s.lock.unlock();
        }
    }

    private Checkout.CheckoutSession finishApproved(S s, Identity who, Checkout.CheckoutSession priced, Vault.Entry entry,
                                                    RiskEngine.Decision decision, Gateway.Result result, boolean mandates) {
        Map<String, Long> qty = new HashMap<>();
        for (Checkout.LineItem li : priced.lineItems()) qty.merge(li.item().id(), li.item().quantity(), Long::sum);
        if (!cat(s).tryReserve(qty)) {
            // Money was authorized for goods we can no longer supply: give it back before anything else.
            Gateway.Result v = gateway.voidAuthorization(result.reference(), "void_" + s.id);
            if (v.outcome() != Gateway.Outcome.APPROVED) {
                log.error("orphan_authorization", "session_id", s.id, "reference", result.reference());
                metrics.inc("orphan_authorizations_total");
            }
            s.state = State.OPEN;
            releaseBudget(s);
            evidence.append(s.merchantId, s.id, "payment_voided", map("reason", "out_of_stock_at_completion", "reference", result.reference()));
            return withMessages(render(s), Checkout.ErrorMessage.of("out_of_stock", "$.items", "An item sold out while your payment was processed; you were not charged."));
        }
        boolean review = decision.action() == RiskEngine.Action.REVIEW;
        s.authRef = result.reference();
        if (!review) {
            Gateway.Result cap;
            try {
                cap = gateway.capture(result.reference(), priced.totalAmount(), "cap_" + s.id);
            } catch (RuntimeException e) {
                log.error("capture_exception", "session_id", s.id, "error", e.getClass().getSimpleName() + ": " + e.getMessage());
                cap = Gateway.Result.unknown("capture not attempted: " + e.getClass().getSimpleName());
            }
            if (cap.outcome() != Gateway.Outcome.APPROVED) {
                // Capture failed or is ambiguous: give the inventory back and try to release the hold. If the capture did in fact
                // succeed the void will be refused and the orphan counter lights up for the reconciliation job.
                cat(s).release(qty);
                Gateway.Result v = gateway.voidAuthorization(result.reference(), "void_" + s.id);
                if (v.outcome() != Gateway.Outcome.APPROVED) {
                    log.error("orphan_authorization", "session_id", s.id, "reference", result.reference());
                    metrics.inc("orphan_authorizations_total");
                }
                s.state = State.OPEN;
                releaseBudget(s);
                evidence.append(s.merchantId, s.id, "payment_voided", map("reason", "capture_failed", "reference", result.reference()));
                throw ApiException.unavailable("the payment could not be completed; you were not charged, retry the request", 2);
            }
        }
        s.captured = !review;
        s.stockHeld = qty;
        vault.markSpent(entry);
        String orderId = Ids.order();
        String status = review ? "manual_review" : "confirmed";
        Checkout.Order order = new Checkout.Order(orderId, s.id, "https://merchant.example/orders/" + orderId, status);
        s.snapshot = withFinal(priced, order);
        s.state = State.COMPLETED;
        risk.recordCompletion(agentId(s), clock.instant());
        evidence.append(s.merchantId, s.id, "payment_authorized", map("reference", result.reference(), "amount", priced.totalAmount(),
                "currency", priced.currency(), "captured", !review));
        evidence.append(s.merchantId, s.id, "order_created", map("order_id", orderId, "amount", priced.totalAmount(), "currency", priced.currency(),
                "status", status, "mandates_verified", mandates, "risk_action", decision.action().name(), "risk_score", (long) decision.score()));
        webhooks.publish(s.merchantId, review ? "order_review_required" : "order_created", orderEvent(s, order, priced));
        metrics.inc("checkout_completed_total", "result", review ? "review" : "approved");
        identities.markFirstTransaction(who, clock.instant()).ifPresent(d -> metrics.observe("time_to_first_transaction_seconds", d.toMillis() / 1000.0));
        return s.snapshot;
    }

    // ================================================================== merchant review of held orders

    public Checkout.CheckoutSession review(Identity who, String id, boolean approve) {
        requireKind(who, Kind.MERCHANT_ADMIN);
        S s = access(who, id);
        s.lock.lock();
        try {
            if (s.state != State.COMPLETED || !s.snapshot.order().status().equals("manual_review")) {
                throw ApiException.conflict("not_in_review", "this order is not awaiting review");
            }
            Checkout.CheckoutSession done = s.snapshot;
            String status;
            if (approve) {
                Gateway.Result r = gateway.capture(s.authRef, done.totalAmount(), "cap_" + s.id);
                if (r.outcome() != Gateway.Outcome.APPROVED) throw ApiException.unavailable("capture did not complete; retry", 2);
                s.captured = true;
                status = "confirmed";
            } else {
                Gateway.Result r = gateway.voidAuthorization(s.authRef, "void_" + s.id);
                if (r.outcome() != Gateway.Outcome.APPROVED) throw ApiException.unavailable("void did not complete; retry", 2);
                cat(s).release(s.stockHeld);
                status = "canceled";
            }
            Checkout.Order o = done.order();
            Checkout.Order updated = new Checkout.Order(o.id(), o.checkoutSessionId(), o.permalinkUrl(), status);
            s.snapshot = withFinal(done, updated);
            evidence.append(s.merchantId, s.id, "order_reviewed", map("decision", approve ? "approved" : "rejected", "reviewer", who.id(), "order_id", o.id()));
            webhooks.publish(s.merchantId, approve ? "order_created" : "order_canceled", orderEvent(s, updated, done));
            metrics.inc("order_reviews_total", "decision", approve ? "approved" : "rejected");
            return s.snapshot;
        } finally {
            s.lock.unlock();
        }
    }

    // ================================================================== internals

    private Checkout.CheckoutSession rejectMandate(S s, Checkout.CheckoutSession live, String code, String detail) {
        evidence.append(s.merchantId, s.id, "mandates_rejected", map("code", code, "detail", detail));
        metrics.inc("mandates_total", "result", code);
        return withMessages(live, Checkout.ErrorMessage.of(code, "$.ap2", detail));
    }

    private void releaseBudget(S s) {
        if (s.mandateOpenId != null) ledger.release(s.mandateOpenId, s.id);
        s.mandateOpenId = null;
    }

    private Map<String, Object> orderEvent(S s, Checkout.Order o, Checkout.CheckoutSession v) {
        return map("checkout_session_id", s.id, "order_id", o.id(), "status", o.status(), "amount", v.totalAmount(), "currency", v.currency());
    }

    private S access(Identity who, String id) {
        S s = sessions.get(id);
        // 404 for "not yours" as well as "not there": a 403 would confirm that someone else's session id exists.
        if (s == null || !s.merchantId.equals(who.merchantId()) || (who.kind() == Kind.AGENT_PLATFORM && !s.owner.equals(who.id()))) {
            throw ApiException.notFound("checkout session not found");
        }
        return s;
    }

    private static void requireKind(Identity who, Kind kind) {
        if (who.kind() != kind) throw ApiException.forbidden("wrong_credential_type", "this endpoint requires a " + kind.name().toLowerCase().replace('_', ' ') + " credential");
    }

    private static void mutableOrThrow(S s) {
        switch (s.state) {
            case COMPLETING -> throw ApiException.conflict("complete_in_progress", "a payment attempt is in progress");
            case COMPLETED -> throw ApiException.methodNotAllowed("session_completed", "checkout session is already completed");
            case CANCELED -> throw ApiException.methodNotAllowed("session_canceled", "checkout session is canceled or expired");
            default -> { }
        }
    }

    private void expire(S s, Instant now) {
        if ((s.state == State.OPEN) && now.isAfter(s.created.plus(SESSION_TTL))) {
            s.state = State.CANCELED;
            evidence.append(s.merchantId, s.id, "session_canceled", map("reason", "expired"));
        }
    }

    private Catalog cat(S s) { return catalogs.apply(s.merchantId); }

    private static String agentId(S s) { return s.agent == null ? null : s.agent.agentId(); }

    /** Prices the session as it stands now; throws 422 for unknown items. */
    private Checkout.CheckoutSession price(S s) {
        Pricing.Quote q = Pricing.price(cat(s), s.items, s.address, s.optionId);
        List<Checkout.Message> msgs = new ArrayList<>(q.messages());
        for (int i = 0; i < q.lines().size(); i++) {
            Checkout.Item it = q.lines().get(i).item();
            long left = cat(s).stock(it.id());
            if (left < it.quantity()) {
                msgs.add(Checkout.ErrorMessage.of("out_of_stock", "$.items[" + i + "]", left == 0 ? "Item is out of stock" : "Only " + left + " left in stock"));
            }
        }
        if (s.buyer == null) msgs.add(Checkout.ErrorMessage.of("missing", "$.buyer", "buyer is required"));
        if (!q.allDigital()) {
            if (s.address == null) msgs.add(Checkout.ErrorMessage.of("missing", "$.fulfillment_address", "fulfillment address is required"));
            else if (!q.options().isEmpty() && q.selectedOptionId() == null && s.optionId == null) {
                msgs.add(Checkout.ErrorMessage.of("missing", "$.fulfillment_option_id", "choose a fulfillment option"));
            }
        }
        boolean blocked = msgs.stream().anyMatch(m -> m instanceof Checkout.ErrorMessage);
        String status = blocked ? "not_ready_for_payment" : "ready_for_payment";
        // An address we cannot ship to leaves no options, which is itself "not ready" even if no message was added.
        if (!q.allDigital() && q.options().isEmpty()) status = "not_ready_for_payment";
        List<Checkout.Link> links = List.of(new Checkout.Link("terms_of_use", "https://merchant.example/terms"),
                new Checkout.Link("privacy_policy", "https://merchant.example/privacy"));
        return new Checkout.CheckoutSession(s.id, s.buyer, status, q.currency(), q.lines(), s.address, q.options(), q.selectedOptionId(),
                q.totals(), msgs, links, new Checkout.PaymentProvider("credence", List.of("card")), null, null, s.created.plus(SESSION_TTL));
    }

    private Checkout.CheckoutSession render(S s) {
        if (s.state == State.COMPLETED) return s.snapshot;
        Checkout.CheckoutSession v = price(s);
        return s.state == State.CANCELED ? withStatus(v, "canceled") : v;
    }

    private static Checkout.CheckoutSession withStatus(Checkout.CheckoutSession v, String status) {
        return new Checkout.CheckoutSession(v.id(), v.buyer(), status, v.currency(), v.lineItems(), v.fulfillmentAddress(), v.fulfillmentOptions(),
                v.fulfillmentOptionId(), v.totals(), v.messages(), v.links(), v.paymentProvider(), v.order(), v.ap2(), v.expiresAt());
    }

    private static Checkout.CheckoutSession withFinal(Checkout.CheckoutSession v, Checkout.Order order) {
        return new Checkout.CheckoutSession(v.id(), v.buyer(), "completed", v.currency(), v.lineItems(), v.fulfillmentAddress(), v.fulfillmentOptions(),
                v.fulfillmentOptionId(), v.totals(), List.of(), v.links(), v.paymentProvider(), order, v.ap2(), v.expiresAt());
    }

    private static Checkout.CheckoutSession withMessages(Checkout.CheckoutSession v, Checkout.Message extra) {
        List<Checkout.Message> m = new ArrayList<>(v.messages());
        m.add(extra);
        return new Checkout.CheckoutSession(v.id(), v.buyer(), v.status(), v.currency(), v.lineItems(), v.fulfillmentAddress(), v.fulfillmentOptions(),
                v.fulfillmentOptionId(), v.totals(), m, v.links(), v.paymentProvider(), v.order(), v.ap2(), v.expiresAt());
    }

    private static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }
}
