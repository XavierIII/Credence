package dev.credence.examples;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.mandate.MerchantAuth;
import dev.credence.sdk.AgentWallet;
import dev.credence.sdk.CredenceClient;
import dev.credence.sdk.CredenceException;
import dev.credence.sdk.Sandbox;
import dev.credence.server.App;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Log;
import java.io.PrintStream;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The shortest honest path from nothing to a confirmed order, with per-step timing.
 *
 * <p>Starts an embedded sandbox, onboards a tenant, then runs two purchases: a plain delegated-payment
 * checkout and a mandate-backed one. Finally shows what a declined card looks like to an integrator.
 * {@code time_to_first_transaction_ms} counts from "no tenant exists" to "first order confirmed" and
 * includes sandbox onboarding. It is measured against an in-process sandbox, so it bounds SDK and
 * server overhead only, not network or PSP latency.
 */
public final class Quickstart {
    private Quickstart() {}

    private static final String ADDR = "{\"name\":\"Ada Lovelace\",\"line_one\":\"1 Main St\",\"city\":\"SF\",\"state\":\"CA\",\"country\":\"US\",\"postal_code\":\"94105\"}";

    public record Result(long timeToFirstTransactionMs, Map<String, Long> stepMs, String firstOrderId, String mandateOrderId, String declineCode) {}

    public static void main(String[] args) throws Exception {
        run(System.out);
    }

    public static Result run(PrintStream out) throws Exception {
        long t0 = System.nanoTime();
        Map<String, Long> steps = new LinkedHashMap<>();
        try (App app = new App(Config.sandboxDefaults(), Clock.systemUTC(), new Log(Clock.systemUTC(), s -> { })).start(0, true)) {
            String base = "http://127.0.0.1:" + app.port();
            long t = System.nanoTime();

            Sandbox.Onboarding ob = Sandbox.onboard(base);
            t = step(out, steps, "onboard", t);
            CredenceClient agent = CredenceClient.builder(base).apiKey(ob.agentApiKey()).build();
            CredenceClient admin = CredenceClient.builder(base).apiKey(ob.adminApiKey()).build();

            // ---- purchase 1: plain delegated payment
            Checkout.CheckoutSession s = agent.createCheckout(Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":[{\"id\":\"sku_tee\",\"quantity\":2}]}")));
            t = step(out, steps, "create_checkout", t);
            if (agent.verifyMerchantAuthorization(s) != MerchantAuth.Result.VALID) throw new IllegalStateException("merchant signature invalid");
            s = agent.updateCheckout(s.id(), update());
            t = step(out, steps, "update_checkout", t);
            String token = agent.delegatePayment(delegation(s, ob.merchantId(), "4242424242424242")).id();
            t = step(out, steps, "delegate_payment", t);
            Checkout.CheckoutSession done = agent.completeCheckout(s.id(), complete(token, null));
            t = step(out, steps, "complete_checkout", t);
            long ttft = (System.nanoTime() - t0) / 1_000_000;
            out.println("order " + done.order().id() + " " + done.order().status() + "  total=" + done.totalAmount() + " " + done.currency());
            out.println("time_to_first_transaction_ms=" + ttft);

            // ---- purchase 2: mandate-backed (user-signed limits, agent-signed closure)
            AgentWallet wallet = AgentWallet.generate(ob.merchantId(), "credence-merchant");
            admin.trustUserKey(wallet.userPublicKey());
            Checkout.CheckoutSession s2 = agent.updateCheckout(agent.createCheckout(Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":[{\"id\":\"sku_tee\",\"quantity\":1}]}"))).id(), update());
            String token2 = agent.delegatePayment(delegation(s2, ob.merchantId(), "4242424242424242")).id();
            AgentWallet.Mandate m = wallet.authorize(s2, token2, new AgentWallet.Policy(10_000, 50_000, Map.of("sku_tee", 5L), Duration.ofHours(1)));
            Checkout.CheckoutSession done2 = agent.completeCheckout(s2.id(), complete(token2, m));
            t = step(out, steps, "mandate_purchase", t);
            out.println("mandate order " + done2.order().id() + " " + done2.order().status());

            // ---- a decline, as the integrator sees it
            Checkout.CheckoutSession s3 = agent.updateCheckout(agent.createCheckout(Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":[{\"id\":\"sku_tee\",\"quantity\":1}]}"))).id(), update());
            String bad = agent.delegatePayment(delegation(s3, ob.merchantId(), "4000000000000002")).id();
            String declineCode = "none";
            try {
                Checkout.CheckoutSession r = agent.completeCheckout(s3.id(), complete(bad, null));
                for (Checkout.Message msg : r.messages()) if (msg instanceof Checkout.ErrorMessage e) declineCode = e.code();
                out.println("decline -> status=" + r.status() + " message_code=" + declineCode);
            } catch (CredenceException e) {
                declineCode = e.code();
                out.println("decline -> HTTP " + e.status() + " " + e.code());
            }
            return new Result(ttft, steps, done.order().id(), done2.order().id(), declineCode);
        }
    }

    private static long step(PrintStream out, Map<String, Long> steps, String name, long since) {
        long now = System.nanoTime();
        long ms = (now - since) / 1_000_000;
        steps.put(name, ms);
        out.printf("  %-18s %5d ms%n", name, ms);
        return now;
    }

    private static Checkout.UpdateRequest update() {
        return Checkout.UpdateRequest.fromJson(JObj.parse("{\"buyer\":{\"name\":\"Ada\",\"email\":\"ada@example.com\"},\"fulfillment_address\":" + ADDR + ",\"fulfillment_option_id\":\"ship_standard\"}"));
    }

    private static DelegatedPayment.Request delegation(Checkout.CheckoutSession s, String merchant, String pan) {
        return DelegatedPayment.Request.fromJson(JObj.parse("{\"payment_method\":{\"type\":\"card\",\"card_number_type\":\"fpan\",\"number\":\"" + pan + "\",\"exp_month\":\"12\",\"exp_year\":\"2030\",\"cvc\":\"123\",\"metadata\":{}},"
                + "\"allowance\":{\"reason\":\"one_time\",\"max_amount\":" + s.totalAmount() + ",\"currency\":\"usd\",\"checkout_session_id\":\"" + s.id() + "\",\"merchant_id\":\"" + merchant
                + "\",\"expires_at\":\"" + Instant.now().plus(Duration.ofMinutes(30)) + "\"},\"risk_signals\":[],\"metadata\":{}}"));
    }

    private static Checkout.CompleteRequest complete(String token, AgentWallet.Mandate m) {
        String ap2 = m == null ? "" : ",\"ap2\":{\"checkout_mandate\":\"" + m.checkoutMandate() + "\",\"payment_mandate\":\"" + m.paymentMandate() + "\"}";
        return Checkout.CompleteRequest.fromJson(JObj.parse("{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"}" + ap2 + "}"));
    }
}
