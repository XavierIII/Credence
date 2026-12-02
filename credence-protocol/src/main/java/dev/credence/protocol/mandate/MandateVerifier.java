package dev.credence.protocol.mandate;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.sign.Signing;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * Stateless verification of a checkout mandate and a payment mandate against a live checkout.
 *
 * <p>The verifier proves: the open mandate was signed by a key we trust for this user; the closed
 * mandate was signed by the agent key that the open mandate delegated to; the closed mandate is bound
 * (by {@code sd_hash}) to that exact open mandate, addressed to this audience, fresh, and commits to
 * this exact checkout and amount; and every constraint holds. It does <em>not</em> remember anything:
 * replay protection and cumulative budgets are the caller's ledger's job, using the keys this class returns.
 */
public final class MandateVerifier {
    private final Function<String, PublicKey> trustedUserKeys; // kid (thumbprint) -> key, or null if unknown
    private final String audience;
    private final Duration maxAge;
    private final Duration skew;

    public MandateVerifier(Function<String, PublicKey> trustedUserKeys, String audience, Duration maxAge, Duration skew) {
        this.trustedUserKeys = trustedUserKeys;
        this.audience = audience;
        this.maxAge = maxAge;
        this.skew = skew;
    }

    /** The checkout-message codes in {@link Checkout#MESSAGE_CODES} that this verifier can produce. */
    public record Failure(String code, String detail) {}

    /** Everything the caller needs after a success. */
    public record Verified(
            String openId, String userKid, String agentKid, String nonceKey, String paymentNonceKey, long amount, String currency,
            List<Constraints.Budget> budgets, Instant openExpiresAt) {}

    public record Outcome(Verified verified, Failure failure) {
        public boolean ok() {
            return failure == null;
        }

        static Outcome fail(String code, String detail) {
            return new Outcome(null, new Failure(code, detail));
        }
    }

    private record Checked(Jose.Jws open, Jose.Jws kb, Map<String, Object> claims, String userKid) {}

    public Outcome verify(String checkoutMandate, String paymentMandate, Checkout.CheckoutSession session, String merchantId,
                          String vaultToken, Instant now) {
        if (checkoutMandate == null || paymentMandate == null) {
            return Outcome.fail("mandate_required", "both checkout_mandate and payment_mandate are required");
        }
        Object[] c = new Object[1];
        Outcome f = check(checkoutMandate, Mandates.VCT_CHECKOUT_OPEN, Mandates.VCT_CHECKOUT, now, c);
        if (f != null) return f;
        Checked checkout = (Checked) c[0];
        f = check(paymentMandate, Mandates.VCT_PAYMENT_OPEN, Mandates.VCT_PAYMENT, now, c);
        if (f != null) return f;
        Checked payment = (Checked) c[0];

        // Both open mandates must come from the same user and delegate to the same agent key.
        if (!checkout.userKid().equals(payment.userKid())) {
            return Outcome.fail("mandate_scope_mismatch", "checkout and payment mandates were issued by different users");
        }
        Object ck = ((Map<?, ?>) checkout.claims().get("cnf")).get("jwk");
        Object pk = ((Map<?, ?>) payment.claims().get("cnf")).get("jwk");
        if (!ck.equals(pk)) return Outcome.fail("mandate_scope_mismatch", "checkout and payment mandates delegate to different agents");

        // ---- closed checkout mandate
        Map<String, Object> cp = checkout.kb().payload();
        String expectedHash = Mandates.checkoutHash(session);
        if (!expectedHash.equals(cp.get("checkout_hash")) || !session.id().equals(cp.get("session_id"))) {
            return Outcome.fail("mandate_scope_mismatch", "checkout mandate does not match the current checkout (it may have changed since the agent signed)");
        }
        if (!merchantId.equals(cp.get("merchant_id"))) return Outcome.fail("mandate_scope_mismatch", "checkout mandate is for another merchant");

        // ---- closed payment mandate
        Map<String, Object> pp = payment.kb().payload();
        if (!expectedHash.equals(pp.get("transaction_id"))) {
            return Outcome.fail("mandate_scope_mismatch", "payment mandate is not bound to this checkout");
        }
        if (!merchantId.equals(pp.get("payee_id"))) return Outcome.fail("mandate_scope_mismatch", "payment mandate names a different payee");
        if (!Mandates.tokenHash(vaultToken).equals(pp.get("token_hash"))) {
            return Outcome.fail("mandate_scope_mismatch", "payment mandate was signed for a different payment credential");
        }
        if (!(pp.get("payment_amount") instanceof Map<?, ?> amt) || !(amt.get("amount") instanceof Long amount)
                || !(amt.get("currency") instanceof String currency)) {
            return Outcome.fail("mandate_scope_mismatch", "payment mandate has no amount");
        }
        if (amount != session.totalAmount() || !currency.equals(session.currency())) {
            return Outcome.fail("mandate_scope_mismatch", "payment mandate amount differs from the checkout total");
        }

        // ---- constraints
        Map<String, Long> cart = new HashMap<>();
        for (Checkout.LineItem li : session.lineItems()) cart.merge(li.item().id(), li.item().quantity(), Long::sum);
        Constraints.Facts facts = new Constraints.Facts(merchantId, cart, merchantId, currency, amount);
        Constraints.Evaluation e1 = Constraints.evaluate(checkout.claims().get("constraints"), Constraints.CHECKOUT_TYPES, facts);
        if (e1.violation().isPresent()) return Outcome.fail("mandate_constraint_violated", e1.violation().get());
        Constraints.Evaluation e2 = Constraints.evaluate(payment.claims().get("constraints"), Constraints.PAYMENT_TYPES, facts);
        if (e2.violation().isPresent()) return Outcome.fail("mandate_constraint_violated", e2.violation().get());

        String openId = String.valueOf(payment.claims().get("jti"));
        Instant exp = Instant.ofEpochSecond((Long) payment.claims().get("exp"));
        String agentKid = thumbprintOfJwk(ck);
        return new Outcome(new Verified(openId, checkout.userKid(), agentKid,
                "ck:" + checkout.userKid() + ":" + cp.get("nonce"), "pm:" + payment.userKid() + ":" + pp.get("nonce"),
                amount, currency, e2.budgets(), exp), null);
    }

    private static String thumbprintOfJwk(Object jwk) {
        try {
            return Jose.thumbprint(Jose.fromJwk(jwk));
        } catch (Jose.JoseException e) {
            return "unknown";
        }
    }

    /** Verifies one open+closed chain. Returns null on success with the result in {@code out[0]}. */
    private Outcome check(String serialized, String openVct, String closedVct, Instant now, Object[] out) {
        SdJwt.Presentation p;
        try {
            p = SdJwt.split(serialized);
        } catch (Jose.JoseException e) {
            return Outcome.fail("mandate_invalid_signature", e.getMessage());
        }
        if (p.kbJwt() == null) return Outcome.fail("mandate_required", "closed mandate (key-binding JWT) is missing");

        Jose.Jws openUnverified;
        try {
            openUnverified = Jose.parse(p.jwt());
        } catch (Jose.JoseException e) {
            return Outcome.fail("mandate_invalid_signature", e.getMessage());
        }
        Object kid = openUnverified.header().get("kid");
        PublicKey userKey = kid instanceof String s ? trustedUserKeys.apply(s) : null;
        if (userKey == null) return Outcome.fail("mandate_invalid_signature", "mandate issuer is not trusted");

        SdJwt.Verified v;
        try {
            v = SdJwt.verifyIssuerPart(p, userKey);
        } catch (Jose.JoseException e) {
            return Outcome.fail("mandate_invalid_signature", e.getMessage());
        }
        Map<String, Object> claims = v.claims();
        if (!openVct.equals(claims.get("vct"))) return Outcome.fail("mandate_scope_mismatch", "wrong mandate type");
        if (!(claims.get("exp") instanceof Long exp) || !(claims.get("iat") instanceof Long iat)) {
            return Outcome.fail("mandate_invalid_signature", "mandate has no iat/exp");
        }
        if (now.getEpochSecond() > exp + skew.getSeconds()) return Outcome.fail("mandate_expired", "open mandate has expired");
        if (iat > now.getEpochSecond() + skew.getSeconds()) return Outcome.fail("mandate_invalid_signature", "mandate issued in the future");
        if (!(claims.get("cnf") instanceof Map<?, ?> cnf) || cnf.get("jwk") == null) {
            return Outcome.fail("agent_missing_key", "open mandate does not delegate to an agent key");
        }

        PublicKey agentKey;
        try {
            agentKey = Jose.fromJwk(cnf.get("jwk"));
        } catch (Jose.JoseException e) {
            return Outcome.fail("agent_missing_key", e.getMessage());
        }
        Jose.Jws kb;
        try {
            kb = Jose.parseAndVerify(p.kbJwt(), agentKey);
        } catch (Jose.JoseException e) {
            return Outcome.fail("mandate_invalid_signature", "closed mandate: " + e.getMessage());
        }
        Map<String, Object> kp = kb.payload();
        if (!"kb+jwt".equals(kb.header().get("typ"))) return Outcome.fail("mandate_invalid_signature", "closed mandate has the wrong typ");
        if (!closedVct.equals(kp.get("vct"))) return Outcome.fail("mandate_scope_mismatch", "closed mandate has the wrong type");
        if (!(kp.get("sd_hash") instanceof String h) || !Signing.constantTimeEquals(h, Signing.sha256B64url(p.signedPortion()))) {
            return Outcome.fail("mandate_invalid_signature", "closed mandate is not bound to this open mandate");
        }
        if (!audience.equals(kp.get("aud"))) return Outcome.fail("mandate_scope_mismatch", "closed mandate is addressed to a different audience");
        if (!(kp.get("nonce") instanceof String n) || n.length() < 8) return Outcome.fail("mandate_invalid_signature", "closed mandate has no usable nonce");
        if (!(kp.get("iat") instanceof Long kiat)) return Outcome.fail("mandate_invalid_signature", "closed mandate has no iat");
        long age = now.getEpochSecond() - kiat;
        if (age > maxAge.getSeconds()) return Outcome.fail("mandate_expired", "closed mandate is too old");
        if (age < -skew.getSeconds()) return Outcome.fail("mandate_invalid_signature", "closed mandate issued in the future");

        out[0] = new Checked(v.jws(), kb, claims, String.valueOf(kid));
        return null;
    }

    /** Convenience for callers that want the first failure's message code only. */
    public static Optional<String> codeOf(Outcome o) {
        return o.ok() ? Optional.empty() : Optional.of(o.failure().code());
    }
}
