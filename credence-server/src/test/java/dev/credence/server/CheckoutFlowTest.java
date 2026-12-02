package dev.credence.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.mandate.Constraints;
import dev.credence.protocol.mandate.Mandates;
import dev.credence.protocol.mandate.SdJwt;
import dev.credence.server.domain.Evidence;
import dev.credence.server.domain.Gateway;
import dev.credence.server.domain.Reporting;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;

class CheckoutFlowTest {
    private static final String GOOD = "4242424242424242";
    private static final String LAPTOP = "[{\"id\":\"sku_laptop\",\"quantity\":1}]";

    private static Gateway slow(Gateway g) {
        return new Gateway() {
            @Override public Result authorize(AuthRequest r) {
                try { Thread.sleep(150); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                return g.authorize(r);
            }
            @Override public Result capture(String ref, long amount, String key) { return g.capture(ref, amount, key); }
            @Override public Result voidAuthorization(String ref, String key) { return g.voidAuthorization(ref, key); }
        };
    }

    private static ApiException fails(Runnable r) { return assertThrows(ApiException.class, r::run); }

    // ------------------------------------------------------------------ basics

    @Test
    void happyPathFromEmptyCartToConfirmedOrder() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession empty = f.create(f.agent, Fixture.TEE2);
        assertEquals("not_ready_for_payment", empty.status());
        assertTrue(Fixture.hasMessage(empty, "missing"));

        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        assertEquals("ready_for_payment", s.status());
        assertEquals(5900, s.totalAmount()); // 2 x 2500 + 8% tax + 500 shipping
        String token = f.token(f.agent, s.id(), 5900, GOOD);

        Checkout.CheckoutSession done = f.svc.complete(f.agent, s.id(), f.completeReq(token));
        assertEquals("completed", done.status());
        assertEquals("confirmed", done.order().status());
        assertEquals(1, f.psp.authorizationsCreated());
        assertEquals(998, f.catalog.stock("sku_tee"));
        assertEquals("order_created", f.webhooks.events(f.cfg.merchantId()).get(0).toJson().get("type"));
        assertTrue(Evidence.verify(f.evidence.forMerchant(f.cfg.merchantId())));
        assertEquals(1, f.metrics.get("checkout_completed_total", "result", "approved"));
    }

    @Test
    void completingTwiceReturnsTheSameOrderAndChargesOnce() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String token = f.token(f.agent, s.id(), 5900, GOOD);
        Checkout.CheckoutSession a = f.svc.complete(f.agent, s.id(), f.completeReq(token));
        Checkout.CheckoutSession b = f.svc.complete(f.agent, s.id(), f.completeReq(token));
        assertEquals(a.order().id(), b.order().id());
        assertEquals(1, f.psp.authorizationsCreated());
    }

    @Test
    void concurrentCompletesChargeExactlyOnce() throws Exception {
        Fixture f = new Fixture(CheckoutFlowTest::slow, 1);
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String token = f.token(f.agent, s.id(), 5900, GOOD);
        int n = 16;
        CountDownLatch go = new CountDownLatch(1);
        Set<String> orders = ConcurrentHashMap.newKeySet();
        Set<String> errors = ConcurrentHashMap.newKeySet();
        try (ExecutorService ex = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<?>> fs = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                fs.add(ex.submit(() -> {
                    go.await();
                    try {
                        orders.add(f.svc.complete(f.agent, s.id(), f.completeReq(token)).order().id());
                    } catch (ApiException e) {
                        errors.add(e.error().code());
                    }
                    return null;
                }));
            }
            go.countDown();
            for (Future<?> fu : fs) fu.get();
        }
        assertEquals(1, f.psp.authorizationsCreated(), "the PSP must see exactly one charge");
        assertEquals(1, orders.size(), "every successful response must carry the same order");
        assertTrue(errors.isEmpty() || errors.equals(Set.of("complete_in_progress")), "losers get a clean 409, got " + errors);
        assertEquals(998, f.catalog.stock("sku_tee"), "stock decremented once");
    }

    @Test
    void timeoutAfterSuccessIsResolvedWithoutDoubleCharge() {
        // Gateway layer retries with the same idempotency key, so the caller never even sees the timeout.
        Fixture withRetry = new Fixture(g -> g, 2);
        Checkout.CheckoutSession s = withRetry.ready(withRetry.agent, Fixture.TEE2);
        String t = withRetry.token(withRetry.agent, s.id(), 5900, "4000000000000341");
        assertEquals("completed", withRetry.svc.complete(withRetry.agent, s.id(), withRetry.completeReq(t)).status());
        assertEquals(1, withRetry.psp.authorizationsCreated());

        // Without gateway retries the first call reports 503 and the client's retry finishes the job.
        Fixture noRetry = new Fixture(g -> g, 1);
        Checkout.CheckoutSession s2 = noRetry.ready(noRetry.agent, Fixture.TEE2);
        String t2 = noRetry.token(noRetry.agent, s2.id(), 5900, "4000000000000341");
        ApiException e = fails(() -> noRetry.svc.complete(noRetry.agent, s2.id(), noRetry.completeReq(t2)));
        assertEquals(503, e.status());
        assertEquals("completed", noRetry.svc.complete(noRetry.agent, s2.id(), noRetry.completeReq(t2)).status());
        assertEquals(1, noRetry.psp.authorizationsCreated());
        assertEquals(998, noRetry.catalog.stock("sku_tee"));
    }

    @Test
    void declinesKeepTheCheckoutOpenAndRepeatedFailuresLookLikeCardTesting() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String bad = f.token(f.agent, s.id(), 5900, "4000000000000002");
        for (int i = 0; i < 2; i++) { // two real declines from the PSP
            Checkout.CheckoutSession r = f.svc.complete(f.agent, s.id(), f.completeReq(bad));
            assertEquals("ready_for_payment", r.status());
            assertTrue(Fixture.hasMessage(r, "payment_declined"));
        }
        assertEquals(1000, f.catalog.stock("sku_tee"), "declines never touch stock");
        // From the third attempt the risk engine stops the session before it reaches the PSP, even with a good card.
        String good = f.token(f.agent, s.id(), 5900, GOOD);
        Checkout.CheckoutSession r = f.svc.complete(f.agent, s.id(), f.completeReq(good));
        assertTrue(Fixture.hasMessage(r, "payment_declined"));
        assertEquals(0, f.psp.authorizationsCreated());
        long pspDeclines = f.evidence.forSession(f.cfg.merchantId(), s.id()).stream().filter(e -> e.type().equals("payment_declined") && "card_declined".equals(e.data().get("code"))).count();
        long riskDeclines = f.evidence.forSession(f.cfg.merchantId(), s.id()).stream().filter(e -> e.type().equals("payment_declined") && "risk_denied".equals(e.data().get("code"))).count();
        assertEquals(2, pspDeclines);
        assertEquals(1, riskDeclines);
        // A fresh checkout is unaffected: the pattern is scoped to the session, not the merchant.
        Checkout.CheckoutSession fresh = f.ready(f.agent, Fixture.TEE2);
        assertEquals("completed", f.svc.complete(f.agent, fresh.id(), f.completeReq(f.token(f.agent, fresh.id(), 5900, GOOD))).status());
    }

    @Test
    void aDeclinedCardCanBeReplacedButAnUnknownOutcomeCannotBeSidestepped() {
        Fixture f = new Fixture(g -> g, 1);
        // Decline, then a different card on the same checkout: a new attempt, so a new PSP idempotency key.
        Checkout.CheckoutSession a = f.ready(f.agent, Fixture.TEE2);
        f.svc.complete(f.agent, a.id(), f.completeReq(f.token(f.agent, a.id(), 5900, "4000000000000002")));
        assertEquals("completed", f.svc.complete(f.agent, a.id(), f.completeReq(f.token(f.agent, a.id(), 5900, GOOD))).status());
        assertEquals(1, f.psp.authorizationsCreated());

        // Unknown outcome on card 1 (it may have been charged): a second card must NOT be tried, or the buyer could pay twice.
        Checkout.CheckoutSession b = f.ready(f.agent, Fixture.TEE2);
        String first = f.token(f.agent, b.id(), 5900, "4000000000000341");
        assertEquals(503, fails(() -> f.svc.complete(f.agent, b.id(), f.completeReq(first))).status());
        String second = f.token(f.agent, b.id(), 5900, GOOD);
        ApiException e = fails(() -> f.svc.complete(f.agent, b.id(), f.completeReq(second)));
        assertEquals(409, e.status());
        assertEquals("payment_outcome_pending", e.error().code());
        assertEquals("completed", f.svc.complete(f.agent, b.id(), f.completeReq(first)).status()); // resolving with the same token works
        assertEquals(2, f.psp.authorizationsCreated());
    }

    @Test
    void threeDsRequirementIsSurfacedAsRequires3ds() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String t = f.token(f.agent, s.id(), 5900, "4000000000003220");
        assertTrue(Fixture.hasMessage(f.svc.complete(f.agent, s.id(), f.completeReq(t)), "requires_3ds"));
    }

    // ------------------------------------------------------------------ binding and isolation

    @Test
    void tokenIsBoundToSessionAmountOwnerAndLifetime() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession a = f.ready(f.agent, Fixture.TEE2);
        Checkout.CheckoutSession b = f.ready(f.agent, Fixture.TEE2);
        String forA = f.token(f.agent, a.id(), 5900, GOOD);
        assertEquals("payment_token_unusable", fails(() -> f.svc.complete(f.agent, b.id(), f.completeReq(forA))).error().code());

        String small = f.token(f.agent, b.id(), 5899, GOOD);
        assertEquals("payment_token_unusable", fails(() -> f.svc.complete(f.agent, b.id(), f.completeReq(small))).error().code());

        String foreign = f.token(f.agent2, b.id(), 5900, GOOD);
        assertEquals("payment_token_invalid", fails(() -> f.svc.complete(f.agent, b.id(), f.completeReq(foreign))).error().code());

        String ok = f.token(f.agent, b.id(), 5900, GOOD);
        f.clock.advance(Duration.ofMinutes(31));
        assertEquals("payment_token_unusable", fails(() -> f.svc.complete(f.agent, b.id(), f.completeReq(ok))).error().code());
        assertEquals(0, f.psp.authorizationsCreated());
    }

    @Test
    void aTokenCannotBeSpentTwice() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String t = f.token(f.agent, s.id(), 20000, GOOD);
        f.svc.complete(f.agent, s.id(), f.completeReq(t));
        Checkout.CheckoutSession other = f.ready(f.agent, Fixture.TEE2);
        // Same token, different session: refused by the allowance binding, and anyway spent.
        assertEquals(422, fails(() -> f.svc.complete(f.agent, other.id(), f.completeReq(t))).status());
    }

    @Test
    void sessionsAreInvisibleAcrossAgentsAndMerchants() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        assertEquals(404, fails(() -> f.svc.get(f.agent2, s.id())).status());
        assertEquals(404, fails(() -> f.svc.get(f.otherMerchantAdmin, s.id())).status());
        assertEquals(404, fails(() -> f.svc.cancel(f.otherMerchantAgent, s.id())).status());
        assertNotNull(f.svc.get(f.admin, s.id())); // the merchant's own admin can read it
    }

    @Test
    void credentialKindIsEnforced() {
        Fixture f = new Fixture();
        assertEquals(403, fails(() -> f.create(f.admin, Fixture.TEE2)).status());
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        assertEquals(403, fails(() -> f.svc.review(f.agent, s.id(), true)).status());
    }

    // ------------------------------------------------------------------ stock and lifecycle

    @Test
    void soldOutItemsAreReportedAndBlockPayment() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession tooMany = f.create(f.agent, "[{\"id\":\"sku_limited\",\"quantity\":3}]");
        assertTrue(Fixture.hasMessage(tooMany, "out_of_stock"));
        assertEquals("not_ready_for_payment", tooMany.status());

        Checkout.CheckoutSession a = f.ready(f.agent, "[{\"id\":\"sku_limited\",\"quantity\":2}]");
        Checkout.CheckoutSession b = f.ready(f.agent, "[{\"id\":\"sku_limited\",\"quantity\":2}]");
        f.svc.complete(f.agent, a.id(), f.completeReq(f.token(f.agent, a.id(), 10800, GOOD)));
        // b was ready when created; now the stock is gone, so the session says so and refuses to take money.
        assertTrue(Fixture.hasMessage(f.svc.get(f.agent, b.id()), "out_of_stock"));
        String tb = f.token(f.agent, b.id(), 10800, GOOD);
        assertEquals("not_ready_for_payment", fails(() -> f.svc.complete(f.agent, b.id(), f.completeReq(tb))).error().code());
        assertEquals(1, f.psp.authorizationsCreated());
    }

    @Test
    void stockLostWhileThePaymentIsInFlightIsVoidedNotKept() throws Exception {
        // Both checkouts pass the readiness check, both authorize at the PSP (slow), only one can get the last two units.
        Fixture f = new Fixture(CheckoutFlowTest::slow, 1);
        Checkout.CheckoutSession a = f.ready(f.agent, "[{\"id\":\"sku_limited\",\"quantity\":2}]");
        Checkout.CheckoutSession b = f.ready(f.agent, "[{\"id\":\"sku_limited\",\"quantity\":2}]");
        String ta = f.token(f.agent, a.id(), 10800, GOOD);
        String tb = f.token(f.agent, b.id(), 10800, GOOD);
        CountDownLatch go = new CountDownLatch(1);
        try (ExecutorService ex = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<Checkout.CheckoutSession> fa = ex.submit(() -> { go.await(); return f.svc.complete(f.agent, a.id(), f.completeReq(ta)); });
            Future<Checkout.CheckoutSession> fb = ex.submit(() -> { go.await(); return f.svc.complete(f.agent, b.id(), f.completeReq(tb)); });
            go.countDown();
            Checkout.CheckoutSession ra = fa.get();
            Checkout.CheckoutSession rb = fb.get();
            boolean aWon = ra.status().equals("completed");
            Checkout.CheckoutSession loser = aWon ? rb : ra;
            assertTrue(aWon ^ rb.status().equals("completed"), "exactly one checkout may complete");
            assertTrue(Fixture.hasMessage(loser, "out_of_stock"));
            assertEquals("ready_for_payment".equals(loser.status()) || "not_ready_for_payment".equals(loser.status()), true);
        }
        assertEquals(0, f.catalog.stock("sku_limited"));
        assertEquals(2, f.psp.authorizationsCreated(), "both were authorized at the PSP...");
        assertEquals(0, f.metrics.get("orphan_authorizations_total"), "...and the loser's authorization was voided");
        assertEquals(1, f.evidence.forMerchant(f.cfg.merchantId()).stream().filter(e -> e.type().equals("payment_voided")).count());
    }

    @Test
    void cancelUpdateAndExpiryRules() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        Checkout.CheckoutSession changed = f.svc.update(f.agent, s.id(), Checkout.UpdateRequest.fromJson(JObj.parse(
                "{\"items\":[{\"id\":\"sku_tee\",\"quantity\":5}]}")));
        assertEquals(12150, changed.totalAmount()); // 5 x 2500, 10% volume discount, 8% tax, free shipping over 10000
        assertEquals("canceled", f.svc.cancel(f.agent, s.id()).status());
        assertEquals(405, fails(() -> f.svc.cancel(f.agent, s.id())).status());
        assertEquals(405, fails(() -> f.svc.update(f.agent, s.id(), Checkout.UpdateRequest.fromJson(JObj.parse("{\"fulfillment_option_id\":\"ship_express\"}")))).status());

        Checkout.CheckoutSession e = f.ready(f.agent, Fixture.TEE2);
        f.clock.advance(Duration.ofMinutes(61));
        assertEquals("canceled", f.svc.get(f.agent, e.id()).status());
        assertEquals(405, fails(() -> f.svc.complete(f.agent, e.id(), f.completeReq("vt_x"))).status());
    }

    @Test
    void unknownItemsAndUnshippableAddressesAreReportedPrecisely() {
        Fixture f = new Fixture();
        ApiException e = fails(() -> f.create(f.agent, "[{\"id\":\"sku_nope\",\"quantity\":1}]"));
        assertEquals(422, e.status());
        assertEquals("item_not_found", e.error().code());
        Checkout.CheckoutSession s = f.create(f.agent, Fixture.TEE2);
        Checkout.CheckoutSession fr = f.svc.update(f.agent, s.id(), Checkout.UpdateRequest.fromJson(JObj.parse(
                "{\"buyer\":" + Fixture.BUYER + ",\"fulfillment_address\":" + Fixture.ADDR.replace("\"US\"", "\"FR\"") + "}")));
        assertEquals("not_ready_for_payment", fr.status());
        assertTrue(Fixture.hasMessage(fr, "invalid"));
        assertTrue(fr.fulfillmentOptions().isEmpty());
    }

    @Test
    void digitalGoodsSkipShippingEntirely() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.svc.create(f.agent, Checkout.CreateRequest.fromJson(JObj.parse(
                "{\"buyer\":" + Fixture.BUYER + ",\"items\":[{\"id\":\"sku_ebook\",\"quantity\":1}]}")));
        assertEquals("ready_for_payment", s.status());
        assertEquals(900, s.totalAmount());
        assertEquals("digital_email", s.fulfillmentOptionId());
    }

    // ------------------------------------------------------------------ mandates

    @Test
    void validMandatesAreVerifiedAndRecordedAsEvidence() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String t = f.token(f.agent, s.id(), 5900, GOOD);
        String[] m = f.mandates(f.svc.get(f.agent, s.id()), t, 10_000, 6000, Map.of("sku_tee", 5L), "a");
        Checkout.CheckoutSession done = f.svc.complete(f.agent, s.id(), f.completeReq(t, m[0], m[1]));
        assertEquals("completed", done.status());
        assertTrue(f.evidence.forSession(f.cfg.merchantId(), s.id()).stream().anyMatch(e -> e.type().equals("mandates_verified")));
        // Evidence stores hashes of the mandates, never the mandates or the token.
        String dump = f.evidence.forMerchant(f.cfg.merchantId()).toString();
        assertFalse(dump.contains(t));
        assertFalse(dump.contains(m[0]));
    }

    @Test
    void cartChangedAfterTheAgentSignedIsRefusedAndNotCharged() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String t = f.token(f.agent, s.id(), 20_000, GOOD);
        String[] m = f.mandates(f.svc.get(f.agent, s.id()), t, 20_000, 20_000, Map.of("sku_tee", 5L), "a");
        f.svc.update(f.agent, s.id(), Checkout.UpdateRequest.fromJson(JObj.parse("{\"items\":[{\"id\":\"sku_tee\",\"quantity\":3}]}")));
        Checkout.CheckoutSession r = f.svc.complete(f.agent, s.id(), f.completeReq(t, m[0], m[1]));
        assertTrue(Fixture.hasMessage(r, "mandate_scope_mismatch"));
        assertEquals("ready_for_payment", r.status());
        assertEquals(0, f.psp.authorizationsCreated());
    }

    @Test
    void cumulativeBudgetIsEnforcedAcrossCheckoutsAndReleasedOnFailure() {
        Fixture f = new Fixture();
        SdJwt.Issued oc = Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, f.user, f.agentKeys.getPublic(),
                List.of(Constraints.allowedMerchants(f.cfg.merchantId()), Constraints.lineItems(Map.of("sku_tee", 5L))), f.clock.instant(), Duration.ofHours(1));
        SdJwt.Issued op = Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, f.user, f.agentKeys.getPublic(),
                List.of(Constraints.maxAmount("usd", 6000), Constraints.allowedPayees(f.cfg.merchantId()), Constraints.budget("usd", 10_000)), f.clock.instant(), Duration.ofHours(1));

        Checkout.CheckoutSession a = f.ready(f.agent, Fixture.TEE2);
        String ta = f.token(f.agent, a.id(), 5900, GOOD);
        String[] ma = f.closeWith(oc, op, f.svc.get(f.agent, a.id()), ta, "a");
        assertEquals("completed", f.svc.complete(f.agent, a.id(), f.completeReq(ta, ma[0], ma[1])).status());

        Checkout.CheckoutSession b = f.ready(f.agent, Fixture.TEE2); // 5900 + 5900 > 10000
        String tb = f.token(f.agent, b.id(), 5900, GOOD);
        String[] mb = f.closeWith(oc, op, f.svc.get(f.agent, b.id()), tb, "b");
        Checkout.CheckoutSession rb = f.svc.complete(f.agent, b.id(), f.completeReq(tb, mb[0], mb[1]));
        assertTrue(Fixture.hasMessage(rb, "mandate_constraint_violated"));
        assertEquals(1, f.psp.authorizationsCreated());
    }

    @Test
    void aNonceReusedAcrossCheckoutsIsAReplay() {
        Fixture f = new Fixture();
        SdJwt.Issued oc = Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, f.user, f.agentKeys.getPublic(),
                List.of(Constraints.allowedMerchants(f.cfg.merchantId()), Constraints.lineItems(Map.of("sku_tee", 5L))), f.clock.instant(), Duration.ofHours(1));
        SdJwt.Issued op = Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, f.user, f.agentKeys.getPublic(),
                List.of(Constraints.maxAmount("usd", 6000), Constraints.allowedPayees(f.cfg.merchantId()), Constraints.budget("usd", 100_000)), f.clock.instant(), Duration.ofHours(1));
        Checkout.CheckoutSession a = f.ready(f.agent, Fixture.TEE2);
        Checkout.CheckoutSession b = f.ready(f.agent, Fixture.TEE2);
        String ta = f.token(f.agent, a.id(), 5900, GOOD);
        String tb = f.token(f.agent, b.id(), 5900, GOOD);
        String[] ma = f.closeWith(oc, op, f.svc.get(f.agent, a.id()), ta, "same");
        String[] mb = f.closeWith(oc, op, f.svc.get(f.agent, b.id()), tb, "same");
        assertEquals("completed", f.svc.complete(f.agent, a.id(), f.completeReq(ta, ma[0], ma[1])).status());
        assertTrue(Fixture.hasMessage(f.svc.complete(f.agent, b.id(), f.completeReq(tb, mb[0], mb[1])), "mandate_replayed"));
        assertEquals(1, f.psp.authorizationsCreated());
    }

    // ------------------------------------------------------------------ risk and review

    @Test
    void largeOrdersWithoutVerifiableIntentAreHeldAndMerchantCanApproveOrReject() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, LAPTOP);
        assertEquals(140_292, s.totalAmount());
        String t = f.token(f.agent, s.id(), 200_000, GOOD);
        Checkout.CheckoutSession held = f.svc.complete(f.agent, s.id(), f.completeReq(t));
        assertEquals("manual_review", held.order().status());
        assertEquals("order_review_required", f.webhooks.events(f.cfg.merchantId()).get(0).toJson().get("type"));
        assertEquals(24, f.catalog.stock("sku_laptop"));

        assertEquals("confirmed", f.svc.review(f.admin, s.id(), true).order().status());
        assertEquals(409, fails(() -> f.svc.review(f.admin, s.id(), true)).status());

        Checkout.CheckoutSession s2 = f.ready(f.agent, LAPTOP);
        f.svc.complete(f.agent, s2.id(), f.completeReq(f.token(f.agent, s2.id(), 200_000, GOOD)));
        assertEquals(23, f.catalog.stock("sku_laptop"));
        assertEquals("canceled", f.svc.review(f.admin, s2.id(), false).order().status());
        assertEquals(24, f.catalog.stock("sku_laptop"), "rejecting a held order restocks it");
    }

    @Test
    void verifiableIntentLetsALargeOrderThrough() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, LAPTOP);
        String t = f.token(f.agent, s.id(), 200_000, GOOD);
        String[] m = f.mandates(f.svc.get(f.agent, s.id()), t, 1_000_000, 200_000, Map.of("sku_laptop", 2L), "a");
        assertEquals("confirmed", f.svc.complete(f.agent, s.id(), f.completeReq(t, m[0], m[1])).order().status());
    }

    @Test
    void hardLimitDeniesEvenWithMandatesAndRevealsNothingAboutWhy() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession s = f.ready(f.agent, "[{\"id\":\"sku_laptop\",\"quantity\":5}]");
        assertTrue(s.totalAmount() > 500_000);
        String t = f.token(f.agent, s.id(), 900_000, GOOD);
        String[] m = f.mandates(f.svc.get(f.agent, s.id()), t, 2_000_000, 900_000, Map.of("sku_laptop", 5L), "a");
        Checkout.CheckoutSession r = f.svc.complete(f.agent, s.id(), f.completeReq(t, m[0], m[1]));
        assertTrue(Fixture.hasMessage(r, "payment_declined"));
        assertFalse(r.toJson().toString().contains("hard_limit"));
        assertEquals(0, f.psp.authorizationsCreated());
        assertTrue(f.evidence.forSession(f.cfg.merchantId(), s.id()).stream().anyMatch(e -> e.type().equals("risk_assessed") && e.data().toString().contains("amount_over_hard_limit")));
    }

    @Test
    void anAgentCompletingManyOrdersInAMinuteIsSlowedDownForReview() {
        Fixture f = new Fixture();
        for (int i = 0; i < 5; i++) {
            Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2, "agent_v");
            assertEquals("confirmed", f.svc.complete(f.agent, s.id(), f.completeReq(f.token(f.agent, s.id(), 5900, GOOD))).order().status());
        }
        Checkout.CheckoutSession sixth = f.ready(f.agent, Fixture.TEE2, "agent_v");
        assertEquals("manual_review", f.svc.complete(f.agent, sixth.id(), f.completeReq(f.token(f.agent, sixth.id(), 5900, GOOD))).order().status());
    }

    // ------------------------------------------------------------------ evidence and reporting

    @Test
    void evidenceIsTamperEvidentAndReportsAreDerivedFromIt() {
        Fixture f = new Fixture();
        Checkout.CheckoutSession ok = f.ready(f.agent, Fixture.TEE2);
        f.svc.complete(f.agent, ok.id(), f.completeReq(f.token(f.agent, ok.id(), 5900, GOOD)));
        Checkout.CheckoutSession dec = f.ready(f.agent, Fixture.TEE2);
        f.svc.complete(f.agent, dec.id(), f.completeReq(f.token(f.agent, dec.id(), 5900, "4000000000000002")));
        Checkout.CheckoutSession big = f.ready(f.agent, LAPTOP);
        f.svc.complete(f.agent, big.id(), f.completeReq(f.token(f.agent, big.id(), 200_000, GOOD)));

        List<Evidence.Entry> chain = f.evidence.forMerchant(f.cfg.merchantId());
        assertTrue(Evidence.verify(chain));
        assertTrue(f.evidence.verifyChain(f.cfg.merchantId()));
        assertEquals(f.evidence.head(f.cfg.merchantId()), chain.get(chain.size() - 1).hash());
        assertTrue(f.evidence.forMerchant("m_other").isEmpty(), "chains are per merchant");

        // Edit one record, drop one, swap two: each must break verification.
        List<Evidence.Entry> edited = new ArrayList<>(chain);
        Evidence.Entry e = chain.get(2);
        edited.set(2, new Evidence.Entry(e.seq(), e.at(), e.merchantId(), e.sessionId(), e.type(), Map.of("amount", 1L), e.prevHash(), e.hash()));
        assertFalse(Evidence.verify(edited));
        List<Evidence.Entry> dropped = new ArrayList<>(chain);
        dropped.remove(3);
        assertFalse(Evidence.verify(dropped));
        List<Evidence.Entry> swapped = new ArrayList<>(chain);
        swapped.set(1, chain.get(2));
        swapped.set(2, chain.get(1));
        assertFalse(Evidence.verify(swapped));

        @SuppressWarnings("unchecked")
        Map<String, Object> summary = (Map<String, Object>) Reporting.transactions(chain).get("summary");
        assertEquals(3L, summary.get("sessions"));
        assertEquals(2L, summary.get("completed"));
        assertEquals(1L, summary.get("declined"));
        assertEquals(1L, summary.get("in_manual_review"));
        assertEquals(5900L + 140_292L, summary.get("gross_merchandise_value_minor"));
        assertEquals(6666L, summary.get("approval_rate_bps"));
        assertEquals(0L, summary.get("mandate_backed_share_bps"));
    }
}
