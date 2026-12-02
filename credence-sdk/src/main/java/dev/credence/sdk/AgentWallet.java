package dev.credence.sdk;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.mandate.Constraints;
import dev.credence.protocol.mandate.Jose;
import dev.credence.protocol.mandate.Mandates;
import dev.credence.protocol.mandate.SdJwt;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * The two key holders in a delegated purchase, in one place for demos and tests: the <b>user's wallet key</b> (signs what the agent
 * is allowed to do) and the <b>agent's key</b> (signs what it is doing now). In a real deployment these live in different systems;
 * the user key never reaches the agent platform.
 */
public final class AgentWallet {
    /** What the user lets the agent do. */
    public record Policy(long perTransactionMax, long budget, Map<String, Long> maxQuantityBySku, Duration validity) {}

    public record Mandate(String checkoutMandate, String paymentMandate) {}

    private final KeyPair user;
    private final KeyPair agent;
    private final String merchantId;
    private final String audience;
    private final Clock clock;

    public AgentWallet(KeyPair user, KeyPair agent, String merchantId, String audience, Clock clock) {
        this.user = user;
        this.agent = agent;
        this.merchantId = merchantId;
        this.audience = audience;
        this.clock = clock;
    }

    public static AgentWallet generate(String merchantId, String audience) {
        return new AgentWallet(Jose.generateKeyPair(), Jose.generateKeyPair(), merchantId, audience, Clock.systemUTC());
    }

    public java.security.PublicKey userPublicKey() { return user.getPublic(); }

    /** Issues both open mandates under {@code policy} and closes them over {@code session}, committing to its exact content and to {@code vaultToken}. */
    public Mandate authorize(Checkout.CheckoutSession session, String vaultToken, Policy policy) {
        SdJwt.Issued oc = Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, user, agent.getPublic(),
                List.of(Constraints.allowedMerchants(merchantId), Constraints.lineItems(policy.maxQuantityBySku())), clock.instant(), policy.validity());
        SdJwt.Issued op = Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, user, agent.getPublic(),
                List.of(Constraints.maxAmount(session.currency(), policy.perTransactionMax()), Constraints.allowedPayees(merchantId),
                        Constraints.budget(session.currency(), policy.budget())), clock.instant(), policy.validity());
        String nonceA = dev.credence.protocol.sign.Signing.randomB64url(12);
        String nonceB = dev.credence.protocol.sign.Signing.randomB64url(12);
        return new Mandate(
                Mandates.closeCheckout(oc, agent.getPrivate(), session, merchantId, audience, nonceA, clock.instant()),
                Mandates.closePayment(op, agent.getPrivate(), session, merchantId, vaultToken, audience, nonceB, clock.instant()));
    }
}
