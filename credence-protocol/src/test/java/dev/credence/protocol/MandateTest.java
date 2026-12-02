package dev.credence.protocol;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.mandate.Constraints;
import dev.credence.protocol.mandate.Jose;
import dev.credence.protocol.mandate.MandateVerifier;
import dev.credence.protocol.mandate.Mandates;
import dev.credence.protocol.mandate.SdJwt;
import dev.credence.protocol.sign.Signing;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class MandateTest {
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static final String AUD = "credence-merchant";
    private static final String MERCHANT = "m_1";

    KeyPair user;
    KeyPair agent;
    Checkout.CheckoutSession session;
    String token = "vt_abc123";

    @BeforeEach
    void setUp() {
        user = Jose.generateKeyPair();
        agent = Jose.generateKeyPair();
        session = session(2, 1000);
    }

    static Checkout.CheckoutSession session(long qty, long unit) {
        long sub = qty * unit;
        return new Checkout.CheckoutSession("cs_1", null, "ready_for_payment", "usd",
                List.of(new Checkout.LineItem("li_1", new Checkout.Item("sku_1", qty), sub, 0, sub, 0, sub)), null, List.of(), null,
                List.of(new Checkout.Total("items_base_amount", "Items", sub), new Checkout.Total("subtotal", "Subtotal", sub),
                        new Checkout.Total("total", "Total", sub)),
                List.of(), List.of(), null, null, null, null);
    }

    MandateVerifier verifier() {
        String kid = Jose.thumbprint(user.getPublic());
        return new MandateVerifier(k -> k.equals(kid) ? user.getPublic() : null, AUD, Duration.ofMinutes(5), Duration.ofSeconds(30));
    }

    SdJwt.Issued openCheckout(Instant at, Duration ttl, List<Map<String, Object>> cons) {
        return Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, user, agent.getPublic(), cons, at, ttl);
    }

    SdJwt.Issued openPayment(Instant at, Duration ttl, List<Map<String, Object>> cons) {
        return Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, user, agent.getPublic(), cons, at, ttl);
    }

    List<Map<String, Object>> okCheckoutCons() {
        return List.of(Constraints.allowedMerchants(MERCHANT), Constraints.lineItems(Map.of("sku_1", 3L)));
    }

    List<Map<String, Object>> okPaymentCons() {
        return List.of(Constraints.maxAmount("usd", 5000), Constraints.allowedPayees(MERCHANT), Constraints.budget("usd", 10_000));
    }

    String[] mandates(Checkout.CheckoutSession s, SdJwt.Issued oc, SdJwt.Issued op, Instant at) {
        return new String[] {
            Mandates.closeCheckout(oc, agent.getPrivate(), s, MERCHANT, AUD, "nonce-checkout-1", at),
            Mandates.closePayment(op, agent.getPrivate(), s, MERCHANT, token, AUD, "nonce-payment-1", at)
        };
    }

    MandateVerifier.Outcome run(String[] m, Checkout.CheckoutSession s) {
        return verifier().verify(m[0], m[1], s, MERCHANT, token, NOW);
    }

    String code(MandateVerifier.Outcome o) {
        return o.ok() ? "ok" : o.failure().code();
    }

    // ------------------------------------------------------------------ JOSE

    @Test
    void joseRoundTripAndTamper() throws Exception {
        String jws = Jose.sign(Map.of("kid", "k"), Map.of("a", 1L), user.getPrivate());
        assertEquals(1L, Jose.parseAndVerify(jws, user.getPublic()).payload().get("a"));
        String[] p = jws.split("\\.");
        String forged = p[0] + "." + Signing.b64url("{\"a\":2}".getBytes(StandardCharsets.UTF_8)) + "." + p[2];
        assertThrows(Jose.JoseException.class, () -> Jose.parseAndVerify(forged, user.getPublic()));
        assertThrows(Jose.JoseException.class, () -> Jose.parseAndVerify(jws, agent.getPublic()));
    }

    @Test
    void joseRejectsAlgNoneAndOtherAlgs() {
        String none = Signing.b64url("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + Signing.b64url("{\"a\":1}".getBytes(StandardCharsets.UTF_8)) + ".AAAA";
        assertThrows(Jose.JoseException.class, () -> Jose.parse(none));
        String hs = Signing.b64url("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + Signing.b64url("{\"a\":1}".getBytes(StandardCharsets.UTF_8)) + "." + Signing.b64url(new byte[64]);
        assertThrows(Jose.JoseException.class, () -> Jose.parse(hs));
        assertThrows(Jose.JoseException.class, () -> Jose.parse("a.b"));
        assertThrows(Jose.JoseException.class, () -> Jose.parse("a.b.c.d"));
    }

    @Test
    void jwkRoundTripAndRejections() throws Exception {
        assertEquals(user.getPublic(), Jose.fromJwk(Jose.toJwk(user.getPublic())));
        Map<String, Object> bad = new LinkedHashMap<>(Jose.toJwk(user.getPublic()));
        bad.put("y", Signing.b64url(new byte[32]));
        assertThrows(Jose.JoseException.class, () -> Jose.fromJwk(bad)); // not on the curve
        Map<String, Object> priv = new LinkedHashMap<>(Jose.toJwk(user.getPublic()));
        priv.put("d", "x");
        assertThrows(Jose.JoseException.class, () -> Jose.fromJwk(priv));
        Map<String, Object> rsa = new LinkedHashMap<>(Jose.toJwk(user.getPublic()));
        rsa.put("kty", "RSA");
        assertThrows(Jose.JoseException.class, () -> Jose.fromJwk(rsa));
    }

    // ------------------------------------------------------------------ SD-JWT

    @Test
    void sdJwtSelectiveDisclosure() throws Exception {
        SdJwt.Issued issued = new SdJwt.Builder().claim("iss", "i").disclosable("email", "a@b.c").disclosable("age", 41L)
                .disclosableArray("nationalities", List.of("US", "DE")).sign(Map.of(), user.getPrivate());
        // Reveal only the email and one array element.
        List<String> reveal = List.of(issued.disclosures().get(0), issued.disclosures().get(3));
        String pres = String.join("~", issued.jwt(), reveal.get(0), reveal.get(1)) + "~";
        SdJwt.Verified v = SdJwt.verifyIssuerPart(SdJwt.split(pres), user.getPublic());
        assertEquals("a@b.c", v.claims().get("email"));
        assertEquals(null, v.claims().get("age"));
        assertEquals(List.of("DE"), v.claims().get("nationalities"));
        assertFalse(v.claims().containsKey("_sd"));
    }

    @Test
    void sdJwtRejectsStrayAndDuplicateDisclosures() throws Exception {
        SdJwt.Issued a = new SdJwt.Builder().claim("iss", "i").disclosable("x", 1L).sign(Map.of(), user.getPrivate());
        SdJwt.Issued b = new SdJwt.Builder().claim("iss", "i").disclosable("y", 2L).sign(Map.of(), user.getPrivate());
        String stray = a.jwt() + "~" + a.disclosures().get(0) + "~" + b.disclosures().get(0) + "~";
        assertThrows(Jose.JoseException.class, () -> SdJwt.verifyIssuerPart(SdJwt.split(stray), user.getPublic()));
        String dup = a.jwt() + "~" + a.disclosures().get(0) + "~" + a.disclosures().get(0) + "~";
        assertThrows(Jose.JoseException.class, () -> SdJwt.verifyIssuerPart(SdJwt.split(dup), user.getPublic()));
    }

    // ------------------------------------------------------------------ mandates: happy path and tampering

    @Test
    void validChainVerifies() {
        String[] m = mandates(session, openCheckout(NOW, Duration.ofHours(1), okCheckoutCons()),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        MandateVerifier.Outcome o = run(m, session);
        assertTrue(o.ok(), o.ok() ? "" : o.failure().detail());
        assertEquals(2000, o.verified().amount());
        assertEquals(1, o.verified().budgets().size());
        assertEquals(10_000, o.verified().budgets().get(0).max());
        assertNotNull(o.verified().paymentNonceKey());
    }

    @Test
    void missingMandatesAreRequired() {
        assertEquals("mandate_required", code(verifier().verify(null, "x", session, MERCHANT, token, NOW)));
        // An open mandate with no closed mandate (no key-binding JWT) is not enough.
        SdJwt.Issued oc = openCheckout(NOW, Duration.ofHours(1), okCheckoutCons());
        String[] m = mandates(session, oc, openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        assertEquals("mandate_required", code(verifier().verify(oc.serialize(null), m[1], session, MERCHANT, token, NOW)));
    }

    @Test
    void cartChangedAfterSigningIsRejected() {
        String[] m = mandates(session, openCheckout(NOW, Duration.ofHours(1), okCheckoutCons()),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        assertEquals("mandate_scope_mismatch", code(run(m, session(3, 1000)))); // agent signed qty 2; merchant now says 3
    }

    @Test
    void paymentMandateCannotBeRedirected() {
        SdJwt.Issued oc = openCheckout(NOW, Duration.ofHours(1), okCheckoutCons());
        SdJwt.Issued op = openPayment(NOW, Duration.ofHours(1), okPaymentCons());
        String[] m = mandates(session, oc, op, NOW);
        assertEquals("mandate_scope_mismatch", code(verifier().verify(m[0], m[1], session, "m_other", token, NOW)));
        assertEquals("mandate_scope_mismatch", code(verifier().verify(m[0], m[1], session, MERCHANT, "vt_swapped", NOW)));
    }

    @Test
    void expiredOpenMandateAndStaleClosedMandate() {
        String[] expired = mandates(session, openCheckout(NOW.minus(Duration.ofHours(2)), Duration.ofHours(1), okCheckoutCons()),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        assertEquals("mandate_expired", code(run(expired, session)));
        String[] stale = mandates(session, openCheckout(NOW, Duration.ofHours(1), okCheckoutCons()),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW.minus(Duration.ofMinutes(10)));
        assertEquals("mandate_expired", code(run(stale, session)));
    }

    @Test
    void wrongAudienceIsRejected() {
        SdJwt.Issued oc = openCheckout(NOW, Duration.ofHours(1), okCheckoutCons());
        SdJwt.Issued op = openPayment(NOW, Duration.ofHours(1), okPaymentCons());
        String ck = Mandates.closeCheckout(oc, agent.getPrivate(), session, MERCHANT, "evil-merchant", "nonce-checkout-1", NOW);
        String pm = Mandates.closePayment(op, agent.getPrivate(), session, MERCHANT, token, AUD, "nonce-payment-1", NOW);
        assertEquals("mandate_scope_mismatch", code(verifier().verify(ck, pm, session, MERCHANT, token, NOW)));
    }

    @Test
    void constraintsAreEnforced() {
        // per-transaction cap lower than the total
        String[] m = mandates(session, openCheckout(NOW, Duration.ofHours(1), okCheckoutCons()),
                openPayment(NOW, Duration.ofHours(1), List.of(Constraints.maxAmount("usd", 1999))), NOW);
        assertEquals("mandate_constraint_violated", code(run(m, session)));
        // item not on the allow list
        m = mandates(session, openCheckout(NOW, Duration.ofHours(1), List.of(Constraints.lineItems(Map.of("sku_other", 5L)))),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        assertEquals("mandate_constraint_violated", code(run(m, session)));
        // quantity over the cap
        m = mandates(session, openCheckout(NOW, Duration.ofHours(1), List.of(Constraints.lineItems(Map.of("sku_1", 1L)))),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        assertEquals("mandate_constraint_violated", code(run(m, session)));
        // merchant not allowed
        m = mandates(session, openCheckout(NOW, Duration.ofHours(1), List.of(Constraints.allowedMerchants("someone_else"))),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        assertEquals("mandate_constraint_violated", code(run(m, session)));
    }

    @Test
    void unknownConstraintTypesFailClosed() {
        Map<String, Object> mystery = new LinkedHashMap<>();
        mystery.put("type", "payment.geofence");
        mystery.put("radius", 5L);
        String[] m = mandates(session, openCheckout(NOW, Duration.ofHours(1), okCheckoutCons()),
                openPayment(NOW, Duration.ofHours(1), List.of(Constraints.maxAmount("usd", 5000), mystery)), NOW);
        assertEquals("mandate_constraint_violated", code(run(m, session)));
        // and a payment constraint smuggled into the checkout mandate is a scope error, not ignored
        m = mandates(session, openCheckout(NOW, Duration.ofHours(1), List.of(Constraints.maxAmount("usd", 5000))),
                openPayment(NOW, Duration.ofHours(1), okPaymentCons()), NOW);
        assertEquals("mandate_constraint_violated", code(run(m, session)));
    }

    @Test
    void untrustedUserKeyIsRejected() {
        KeyPair mallory = Jose.generateKeyPair();
        SdJwt.Issued oc = Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, mallory, agent.getPublic(), okCheckoutCons(), NOW, Duration.ofHours(1));
        SdJwt.Issued op = openPayment(NOW, Duration.ofHours(1), okPaymentCons());
        assertEquals("mandate_invalid_signature", code(run(mandates(session, oc, op, NOW), session)));
    }

    @Test
    void closedMandateSignedByTheWrongAgentIsRejected() {
        KeyPair rogue = Jose.generateKeyPair();
        SdJwt.Issued oc = openCheckout(NOW, Duration.ofHours(1), okCheckoutCons());
        SdJwt.Issued op = openPayment(NOW, Duration.ofHours(1), okPaymentCons());
        String ck = Mandates.closeCheckout(oc, rogue.getPrivate(), session, MERCHANT, AUD, "nonce-checkout-1", NOW);
        String pm = Mandates.closePayment(op, agent.getPrivate(), session, MERCHANT, token, AUD, "nonce-payment-1", NOW);
        assertEquals("mandate_invalid_signature", code(verifier().verify(ck, pm, session, MERCHANT, token, NOW)));
    }

    @Test
    void closedMandateCannotBeGraftedOntoAnotherOpenMandate() {
        SdJwt.Issued oc1 = openCheckout(NOW, Duration.ofHours(1), List.of(Constraints.allowedMerchants("someone_else")));
        SdJwt.Issued oc2 = openCheckout(NOW, Duration.ofHours(1), okCheckoutCons());
        SdJwt.Issued op = openPayment(NOW, Duration.ofHours(1), okPaymentCons());
        // Take the closed (key-binding) part signed against oc1 and staple it to the more permissive oc2.
        String closed = Mandates.closeCheckout(oc1, agent.getPrivate(), session, MERCHANT, AUD, "nonce-checkout-1", NOW);
        String kb = closed.substring(closed.lastIndexOf('~') + 1);
        String grafted = oc2.serialize(null) + kb;
        String pm = Mandates.closePayment(op, agent.getPrivate(), session, MERCHANT, token, AUD, "nonce-payment-1", NOW);
        assertEquals("mandate_invalid_signature", code(verifier().verify(grafted, pm, session, MERCHANT, token, NOW)));
    }

    @Test
    void checkoutAndPaymentMandatesMustShareUserAndAgent() {
        KeyPair otherAgent = Jose.generateKeyPair();
        SdJwt.Issued oc = openCheckout(NOW, Duration.ofHours(1), okCheckoutCons());
        SdJwt.Issued op = Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, user, otherAgent.getPublic(), okPaymentCons(), NOW, Duration.ofHours(1));
        String ck = Mandates.closeCheckout(oc, agent.getPrivate(), session, MERCHANT, AUD, "nonce-checkout-1", NOW);
        String pm = Mandates.closePayment(op, otherAgent.getPrivate(), session, MERCHANT, token, AUD, "nonce-payment-1", NOW);
        assertEquals("mandate_scope_mismatch", code(verifier().verify(ck, pm, session, MERCHANT, token, NOW)));
    }

    @Test
    void mandateTypesCannotBeSwapped() {
        SdJwt.Issued oc = openCheckout(NOW, Duration.ofHours(1), okCheckoutCons());
        SdJwt.Issued op = openPayment(NOW, Duration.ofHours(1), okPaymentCons());
        String[] m = mandates(session, oc, op, NOW);
        assertEquals("mandate_scope_mismatch", code(verifier().verify(m[1], m[0], session, MERCHANT, token, NOW)));
    }

    @Test
    void checkoutHashIgnoresMessagesButNotMoney() {
        Checkout.CheckoutSession withMsg = new Checkout.CheckoutSession(session.id(), null, session.status(), session.currency(),
                session.lineItems(), null, List.of(), null, session.totals(),
                List.of(Checkout.ErrorMessage.of("invalid", null, "noise")), List.of(), null, null, null, null);
        assertEquals(Mandates.checkoutHash(session), Mandates.checkoutHash(withMsg));
        assertTrue(!Mandates.checkoutHash(session).equals(Mandates.checkoutHash(session(2, 1001))));
        assertNotNull(Json.canonical(Jose.toJwk(user.getPublic())));
    }

    @Test
    void merchantAuthorizationIsADetachedSignatureOverTheCanonicalCheckout() {
        Map<String, Object> checkout = new LinkedHashMap<>(session.toJson());
        String kid = Jose.thumbprint(user.getPublic());
        String jws = dev.credence.protocol.mandate.MerchantAuth.sign(checkout, user.getPrivate(), kid);
        assertTrue(jws.contains(".."), "payload segment is detached");
        java.util.function.Function<String, java.security.PublicKey> keys = k -> k.equals(kid) ? user.getPublic() : null;
        assertEquals(dev.credence.protocol.mandate.MerchantAuth.Result.VALID, dev.credence.protocol.mandate.MerchantAuth.verify(checkout, jws, keys));
        // Key order must not matter (canonical form), but any price change must.
        Map<String, Object> reordered = new java.util.TreeMap<>(java.util.Comparator.reverseOrder());
        reordered.putAll(checkout);
        assertEquals(dev.credence.protocol.mandate.MerchantAuth.Result.VALID, dev.credence.protocol.mandate.MerchantAuth.verify(reordered, jws, keys));
        Map<String, Object> cheaper = new LinkedHashMap<>(Json.parse(Json.write(checkout)) instanceof Map<?, ?> m ? castMap(m) : Map.of());
        cheaper.put("currency", "eur");
        assertEquals(dev.credence.protocol.mandate.MerchantAuth.Result.BAD_SIGNATURE, dev.credence.protocol.mandate.MerchantAuth.verify(cheaper, jws, keys));
        assertEquals(dev.credence.protocol.mandate.MerchantAuth.Result.UNKNOWN_KEY, dev.credence.protocol.mandate.MerchantAuth.verify(checkout, jws, k -> null));
        assertEquals(dev.credence.protocol.mandate.MerchantAuth.Result.MALFORMED, dev.credence.protocol.mandate.MerchantAuth.verify(checkout, jws.replace("..", ".x."), keys));
        assertEquals(dev.credence.protocol.mandate.MerchantAuth.Result.MALFORMED, dev.credence.protocol.mandate.MerchantAuth.verify(checkout, null, keys));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Map<?, ?> m) { return (Map<String, Object>) m; }
}
