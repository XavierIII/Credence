package dev.credence.protocol.mandate;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.sign.Signing;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Issuing side of the mandate model (what a user's wallet and an agent do).
 *
 * <p>Two layers, mirroring AP2's open/closed split:
 * <ol>
 *   <li><b>Open mandate</b>: signed by the user's key. Delegates authority to the agent's key
 *       ({@code cnf.jwk}) within {@code constraints} until {@code exp}. This is "what the user allowed".</li>
 *   <li><b>Closed mandate</b>: signed by the agent's key, carried in the SD-JWT key-binding slot, with
 *       {@code sd_hash} binding it to exactly one open mandate. This is "what the agent is doing now",
 *       bound to one concrete checkout (or payment) for one merchant audience and one nonce.</li>
 * </ol>
 *
 * <p>This is Credence's simplified chaining, not byte-compatible with the AP2 reference
 * implementation; see docs/PROTOCOLS.md.
 */
public final class Mandates {
    private Mandates() {}

    public static final String VCT_CHECKOUT_OPEN = "mandate.checkout.open";
    public static final String VCT_PAYMENT_OPEN = "mandate.payment.open";
    public static final String VCT_CHECKOUT = "mandate.checkout";
    public static final String VCT_PAYMENT = "mandate.payment";

    /** The stable subset of a checkout that a closed checkout mandate commits to. Messages, links and expiry are excluded on purpose. */
    public static String checkoutHash(Checkout.CheckoutSession s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.id());
        m.put("currency", s.currency());
        m.put("line_items", s.lineItems().stream().map(Checkout.LineItem::toJson).toList());
        m.put("totals", s.totals().stream().map(Checkout.Total::toJson).toList());
        if (s.fulfillmentOptionId() != null) m.put("fulfillment_option_id", s.fulfillmentOptionId());
        return Signing.sha256B64url(Json.canonical(m));
    }

    public static String tokenHash(String vaultToken) {
        return Signing.sha256B64url(vaultToken);
    }

    /** Wallet side: the user signs an open mandate that delegates to {@code agentKey}. */
    public static SdJwt.Issued issueOpen(
            String vct, KeyPair userKey, PublicKey agentKey, List<Map<String, Object>> constraints, Instant now, Duration ttl) {
        SdJwt.Builder b = new SdJwt.Builder()
                .claim("vct", vct)
                .claim("iss", Jose.thumbprint(userKey.getPublic()))
                .claim("iat", now.getEpochSecond())
                .claim("exp", now.plus(ttl).getEpochSecond())
                .claim("jti", Signing.randomB64url(12))
                .claim("cnf", Map.of("jwk", Jose.toJwk(agentKey)))
                .claim("constraints", constraints);
        return b.sign(Map.of("typ", "dc+sd-jwt", "kid", Jose.thumbprint(userKey.getPublic())), userKey.getPrivate());
    }

    /** Agent side: close a checkout mandate for one concrete checkout. Returns the full presentation string. */
    public static String closeCheckout(
            SdJwt.Issued open, PrivateKey agentKey, Checkout.CheckoutSession session, String merchantId, String aud, String nonce, Instant now) {
        String base = open.serialize(null);
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("vct", VCT_CHECKOUT);
        extra.put("checkout_hash", checkoutHash(session));
        extra.put("session_id", session.id());
        extra.put("merchant_id", merchantId);
        return base + SdJwt.keyBindingJwt(agentKey, base, aud, nonce, now.getEpochSecond(), extra);
    }

    /** Agent side: close a payment mandate, committing to payee, amount and (by hash) the payment credential. */
    public static String closePayment(
            SdJwt.Issued open, PrivateKey agentKey, Checkout.CheckoutSession session, String payee, String vaultToken, String aud,
            String nonce, Instant now) {
        String base = open.serialize(null);
        Map<String, Object> amount = new LinkedHashMap<>();
        amount.put("amount", session.totalAmount());
        amount.put("currency", session.currency());
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("vct", VCT_PAYMENT);
        extra.put("transaction_id", checkoutHash(session)); // ties the payment to the exact checkout it pays for
        extra.put("payee_id", payee);
        extra.put("payment_amount", amount);
        extra.put("token_hash", tokenHash(vaultToken));
        return base + SdJwt.keyBindingJwt(agentKey, base, aud, nonce, now.getEpochSecond(), extra);
    }
}
