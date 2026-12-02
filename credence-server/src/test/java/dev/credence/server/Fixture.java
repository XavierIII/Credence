package dev.credence.server;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.mandate.Jose;
import dev.credence.protocol.mandate.Constraints;
import dev.credence.protocol.mandate.Mandates;
import dev.credence.protocol.mandate.SdJwt;
import dev.credence.server.domain.Catalog;
import dev.credence.server.domain.CheckoutService;
import dev.credence.server.domain.Evidence;
import dev.credence.server.domain.Gateway;
import dev.credence.server.domain.Identities;
import dev.credence.server.domain.Identities.Identity;
import dev.credence.server.domain.ResilientGateway;
import dev.credence.server.domain.RiskEngine;
import dev.credence.server.domain.SandboxGateway;
import dev.credence.server.domain.SpendLedger;
import dev.credence.server.domain.Vault;
import dev.credence.server.domain.Webhooks;
import dev.credence.server.platform.CircuitBreaker;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Log;
import dev.credence.server.platform.Metrics;
import java.io.IOException;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.UnaryOperator;

/** Wires the whole domain with a controllable clock, a sandbox PSP and recording sinks. */
final class Fixture {
    static final String ADDR = "{\"name\":\"Ada Lovelace\",\"line_one\":\"1 Main St\",\"city\":\"SF\",\"state\":\"CA\",\"country\":\"US\",\"postal_code\":\"94105\"}";
    static final String BUYER = "{\"name\":\"Ada\",\"email\":\"ada@example.com\"}";
    static final String TEE2 = "[{\"id\":\"sku_tee\",\"quantity\":2}]";

    final TestClock clock = new TestClock(Instant.parse("2026-12-01T12:00:00Z"));
    final Config cfg = Config.sandboxDefaults();
    final Metrics metrics = new Metrics();
    final List<String> logLines = new CopyOnWriteArrayList<>();
    final Log log = new Log(clock, logLines::add);
    final Catalog catalog = Catalog.sandbox();
    final SandboxGateway psp = new SandboxGateway();
    final Gateway gateway;
    final Vault vault = new Vault(cfg.vaultKey(), clock);
    final RiskEngine risk = new RiskEngine(cfg.reviewThresholdMinor(), cfg.hardLimitMinor());
    final Evidence evidence = new Evidence(clock);
    final SpendLedger ledger = new SpendLedger();
    final List<byte[]> delivered = new CopyOnWriteArrayList<>();
    volatile int webhookStatus = 200;
    final Webhooks webhooks;
    final Identities identities = new Identities(clock);
    final CheckoutService svc;
    final Identity agent, agent2, admin, otherMerchantAgent, otherMerchantAdmin;
    final KeyPair user = Jose.generateKeyPair();
    final KeyPair agentKeys = Jose.generateKeyPair();

    Fixture() { this(g -> g, 2); }

    Fixture(UnaryOperator<Gateway> wrap, int gatewayAttempts) {
        this.gateway = new ResilientGateway(wrap.apply(psp), new CircuitBreaker(5, Duration.ofSeconds(30), clock), metrics, Duration.ofSeconds(2), gatewayAttempts);
        this.webhooks = new Webhooks(clock, (url, headers, body) -> {
            delivered.add(body);
            if (webhookStatus < 0) throw new IOException("connection refused");
            return webhookStatus;
        }, metrics, log, true);
        this.svc = new CheckoutService(cfg, clock, m -> catalog, vault, gateway, risk, evidence, ledger, webhooks, identities, metrics, log);
        svc.trustUserKey(user.getPublic());
        agent = identities.issue(Identities.Kind.AGENT_PLATFORM, cfg.merchantId(), false).identity();
        agent2 = identities.issue(Identities.Kind.AGENT_PLATFORM, cfg.merchantId(), false).identity();
        admin = identities.issue(Identities.Kind.MERCHANT_ADMIN, cfg.merchantId(), false).identity();
        otherMerchantAgent = identities.issue(Identities.Kind.AGENT_PLATFORM, "m_other", false).identity();
        otherMerchantAdmin = identities.issue(Identities.Kind.MERCHANT_ADMIN, "m_other", false).identity();
        webhooks.register(cfg.merchantId(), "http://127.0.0.1:9/hook", "0123456789abcdef0123456789abcdef".getBytes());
    }

    // ------------------------------------------------------------------ builders

    Checkout.CheckoutSession create(Identity who, String itemsJson) {
        return svc.create(who, Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":" + itemsJson + "}")));
    }

    /** A session that is ready for payment: buyer, address and standard shipping chosen. */
    Checkout.CheckoutSession ready(Identity who, String itemsJson) { return ready(who, itemsJson, null); }

    Checkout.CheckoutSession ready(Identity who, String itemsJson, String agentId) {
        String agentPart = agentId == null ? "" : ",\"agent\":{\"id\":\"" + agentId + "\"}";
        Checkout.CheckoutSession s = svc.create(who, Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":" + itemsJson + agentPart + "}")));
        return svc.update(who, s.id(), Checkout.UpdateRequest.fromJson(JObj.parse(
                "{\"buyer\":" + BUYER + ",\"fulfillment_address\":" + ADDR + ",\"fulfillment_option_id\":\"ship_standard\"}")));
    }

    String token(Identity who, String sessionId, long max, String pan) {
        String exp = clock.instant().plus(Duration.ofMinutes(30)).toString();
        String json = "{\"payment_method\":{\"type\":\"card\",\"card_number_type\":\"fpan\",\"number\":\"" + pan + "\",\"exp_month\":\"12\",\"exp_year\":\"2030\","
                + "\"name\":\"Ada\",\"cvc\":\"123\",\"metadata\":{}},\"allowance\":{\"reason\":\"one_time\",\"max_amount\":" + max
                + ",\"currency\":\"usd\",\"checkout_session_id\":\"" + sessionId + "\",\"merchant_id\":\"" + cfg.merchantId() + "\",\"expires_at\":\"" + exp
                + "\"},\"risk_signals\":[],\"metadata\":{}}";
        return vault.store(who.id(), DelegatedPayment.Request.fromJson(JObj.parse(json))).id();
    }

    Checkout.CompleteRequest completeReq(String token) {
        return Checkout.CompleteRequest.fromJson(JObj.parse("{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"}}"));
    }

    Checkout.CompleteRequest completeReq(String token, String checkoutMandate, String paymentMandate) {
        return Checkout.CompleteRequest.fromJson(JObj.parse("{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"},\"ap2\":{\"checkout_mandate\":\""
                + checkoutMandate + "\",\"payment_mandate\":\"" + paymentMandate + "\"}}"));
    }

    /** User signs open mandates for the agent; the agent closes them over this exact checkout. Returns {checkout, payment}. */
    String[] mandates(Checkout.CheckoutSession live, String token, long budgetMax, long perTxMax, Map<String, Long> skuCaps, String nonceSuffix) {
        SdJwt.Issued oc = Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, user, agentKeys.getPublic(),
                List.of(Constraints.allowedMerchants(cfg.merchantId()), Constraints.lineItems(skuCaps)), clock.instant(), Duration.ofHours(1));
        SdJwt.Issued op = Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, user, agentKeys.getPublic(),
                List.of(Constraints.maxAmount("usd", perTxMax), Constraints.allowedPayees(cfg.merchantId()), Constraints.budget("usd", budgetMax)), clock.instant(), Duration.ofHours(1));
        return closeWith(oc, op, live, token, nonceSuffix);
    }

    String[] closeWith(SdJwt.Issued oc, SdJwt.Issued op, Checkout.CheckoutSession live, String token, String nonceSuffix) {
        return new String[] {
            Mandates.closeCheckout(oc, agentKeys.getPrivate(), live, cfg.merchantId(), cfg.audience(), "ck-nonce-" + nonceSuffix, clock.instant()),
            Mandates.closePayment(op, agentKeys.getPrivate(), live, cfg.merchantId(), token, cfg.audience(), "pm-nonce-" + nonceSuffix, clock.instant())
        };
    }

    static boolean hasMessage(Checkout.CheckoutSession s, String code) {
        return s.messages().stream().anyMatch(m -> m instanceof Checkout.ErrorMessage e && e.code().equals(code));
    }
}
