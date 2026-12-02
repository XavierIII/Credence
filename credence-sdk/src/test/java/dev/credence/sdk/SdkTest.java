package dev.credence.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.mandate.MerchantAuth;
import dev.credence.server.App;
import dev.credence.server.domain.Identities;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Log;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class SdkTest {
    static final String ADDR = "{\"name\":\"Ada Lovelace\",\"line_one\":\"1 Main St\",\"city\":\"SF\",\"state\":\"CA\",\"country\":\"US\",\"postal_code\":\"94105\"}";

    // ------------------------------------------------------------------ helpers

    private static App sandbox() throws IOException {
        return new App(Config.sandboxDefaults(), Clock.systemUTC(), new Log(Clock.systemUTC(), s -> { })).start(0, true);
    }

    private static String url(App a) { return "http://127.0.0.1:" + a.port(); }

    private static Checkout.CreateRequest cart(int qty) {
        return Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":[{\"id\":\"sku_tee\",\"quantity\":" + qty + "}]}"));
    }

    private static Checkout.UpdateRequest ship() {
        return Checkout.UpdateRequest.fromJson(JObj.parse("{\"buyer\":{\"name\":\"Ada\",\"email\":\"ada@example.com\"},\"fulfillment_address\":" + ADDR + ",\"fulfillment_option_id\":\"ship_standard\"}"));
    }

    private static DelegatedPayment.Request delegation(String sessionId, String merchant, long max, String pan) {
        return DelegatedPayment.Request.fromJson(JObj.parse("{\"payment_method\":{\"type\":\"card\",\"card_number_type\":\"fpan\",\"number\":\"" + pan + "\",\"exp_month\":\"12\",\"exp_year\":\"2030\",\"cvc\":\"123\",\"metadata\":{}},"
                + "\"allowance\":{\"reason\":\"one_time\",\"max_amount\":" + max + ",\"currency\":\"usd\",\"checkout_session_id\":\"" + sessionId + "\",\"merchant_id\":\"" + merchant
                + "\",\"expires_at\":\"" + Instant.now().plus(Duration.ofMinutes(30)) + "\"},\"risk_signals\":[],\"metadata\":{}}"));
    }

    private static Checkout.CompleteRequest complete(String token) {
        return Checkout.CompleteRequest.fromJson(JObj.parse("{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"}}"));
    }

    /** A scripted server that records every request it receives. */
    private static final class Scripted implements AutoCloseable {
        record Seen(String method, String path, Map<String, String> headers) {}
        record Reply(int status, Map<String, String> headers, String body) {}

        final HttpServer server;
        final List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        final List<Reply> script;

        Scripted(List<Reply> script) throws IOException {
            this.script = script;
            server = HttpServer.create(new InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/", ex -> {
                try (ex) {
                    Map<String, String> h = new java.util.HashMap<>();
                    ex.getRequestHeaders().forEach((k, v) -> h.put(k.toLowerCase(), v.get(0)));
                    ex.getRequestBody().readAllBytes();
                    int i = seen.size();
                    seen.add(new Seen(ex.getRequestMethod(), ex.getRequestURI().getPath(), h));
                    Reply r = script.get(Math.min(i, script.size() - 1));
                    r.headers().forEach((k, v) -> ex.getResponseHeaders().set(k, v));
                    byte[] b = r.body().getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/json");
                    ex.sendResponseHeaders(r.status(), b.length);
                    ex.getResponseBody().write(b);
                }
            });
            server.start();
        }

        String url() { return "http://127.0.0.1:" + server.getAddress().getPort(); }

        @Override public void close() { server.stop(0); }
    }

    private static final String OK_DELEGATE = "{\"id\":\"vt_1\",\"created\":\"2026-12-01T12:00:00Z\",\"metadata\":{}}";
    private static final String ERR_503 = "{\"type\":\"service_unavailable\",\"code\":\"unavailable\",\"message\":\"try later\"}";

    private static Scripted.Reply reply(int status, String body, String... headers) {
        Map<String, String> h = new java.util.HashMap<>();
        for (int i = 0; i < headers.length; i += 2) h.put(headers[i], headers[i + 1]);
        return new Scripted.Reply(status, h, body);
    }

    // ------------------------------------------------------------------ end to end against the real server

    @Test
    void firstTransactionEndToEndWithTheTypedClient() throws Exception {
        try (App app = sandbox()) {
            Sandbox.Onboarding ob = Sandbox.onboard(url(app));
            CredenceClient agent = CredenceClient.builder(url(app)).apiKey(ob.agentApiKey()).build();
            CredenceClient admin = CredenceClient.builder(url(app)).apiKey(ob.adminApiKey()).build();

            Checkout.CheckoutSession s = agent.createCheckout(cart(2));
            assertEquals("not_ready_for_payment", s.status());
            assertEquals(MerchantAuth.Result.VALID, agent.verifyMerchantAuthorization(s));
            s = agent.updateCheckout(s.id(), ship());
            assertEquals("ready_for_payment", s.status());
            assertEquals(MerchantAuth.Result.VALID, agent.verifyMerchantAuthorization(s), "every response is signed, including the ready one");

            String token = agent.delegatePayment(delegation(s.id(), ob.merchantId(), s.totalAmount(), "4242424242424242")).id();
            Checkout.CheckoutSession done = agent.completeCheckout(s.id(), complete(token));
            assertEquals("confirmed", done.order().status());
            assertEquals(done.order().id(), agent.getCheckout(s.id()).order().id());
            assertFalse(agent.evidence(s.id()).isEmpty());

            @SuppressWarnings("unchecked") Map<String, Object> summary = (Map<String, Object>) admin.transactionReport().get("summary");
            assertEquals(1L, summary.get("completed"));
            assertEquals(s.totalAmount(), summary.get("gross_merchandise_value_minor"));
        }
    }

    @Test
    void aSessionAlteredAfterTheMerchantSignedItFailsVerification() throws Exception {
        try (App app = sandbox()) {
            Sandbox.Onboarding ob = Sandbox.onboard(url(app));
            CredenceClient agent = CredenceClient.builder(url(app)).apiKey(ob.agentApiKey()).build();
            Checkout.CheckoutSession s = agent.createCheckout(cart(1));
            List<Checkout.Total> cheaper = new ArrayList<>();
            for (Checkout.Total t : s.totals()) cheaper.add(t.type().equals("total") ? new Checkout.Total("total", t.displayText(), 1) : t);
            Checkout.CheckoutSession forged = new Checkout.CheckoutSession(s.id(), s.buyer(), s.status(), s.currency(), s.lineItems(), s.fulfillmentAddress(),
                    s.fulfillmentOptions(), s.fulfillmentOptionId(), cheaper, s.messages(), s.links(), s.paymentProvider(), s.order(), s.ap2(), s.expiresAt());
            assertEquals(MerchantAuth.Result.BAD_SIGNATURE, agent.verifyMerchantAuthorization(forged));
            Checkout.CheckoutSession unsigned = new Checkout.CheckoutSession(s.id(), s.buyer(), s.status(), s.currency(), s.lineItems(), s.fulfillmentAddress(),
                    s.fulfillmentOptions(), s.fulfillmentOptionId(), s.totals(), s.messages(), s.links(), s.paymentProvider(), s.order(), null, s.expiresAt());
            assertEquals(MerchantAuth.Result.MALFORMED, agent.verifyMerchantAuthorization(unsigned));
        }
    }

    @Test
    void mandateBackedPurchaseThroughTheWalletHelper() throws Exception {
        try (App app = sandbox()) {
            Sandbox.Onboarding ob = Sandbox.onboard(url(app));
            CredenceClient agent = CredenceClient.builder(url(app)).apiKey(ob.agentApiKey()).build();
            CredenceClient admin = CredenceClient.builder(url(app)).apiKey(ob.adminApiKey()).build();
            AgentWallet wallet = AgentWallet.generate(ob.merchantId(), "credence-merchant");
            admin.trustUserKey(wallet.userPublicKey());

            Checkout.CheckoutSession s = agent.updateCheckout(agent.createCheckout(cart(2)).id(), ship());
            assertEquals(MerchantAuth.Result.VALID, agent.verifyMerchantAuthorization(s)); // check the price BEFORE the user signs
            String token = agent.delegatePayment(delegation(s.id(), ob.merchantId(), s.totalAmount(), "4242424242424242")).id();
            AgentWallet.Mandate m = wallet.authorize(s, token, new AgentWallet.Policy(10_000, 50_000, Map.of("sku_tee", 5L), Duration.ofHours(1)));
            Checkout.CheckoutSession done = agent.completeCheckout(s.id(), Checkout.CompleteRequest.fromJson(JObj.parse(
                    "{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"},\"ap2\":{\"checkout_mandate\":\"" + m.checkoutMandate() + "\",\"payment_mandate\":\"" + m.paymentMandate() + "\"}}")));
            assertEquals("completed", done.status());
            @SuppressWarnings("unchecked") Map<String, Object> summary = (Map<String, Object>) admin.transactionReport().get("summary");
            assertEquals(10_000L, summary.get("mandate_backed_share_bps"));
        }
    }

    @Test
    void errorsCarryEverythingNeededToActOnThem() throws Exception {
        try (App app = sandbox()) {
            Sandbox.Onboarding ob = Sandbox.onboard(url(app));
            CredenceClient agent = CredenceClient.builder(url(app)).apiKey(ob.agentApiKey()).retry(RetryPolicy.none()).build();
            CredenceException bad = assertThrows(CredenceException.class, () -> agent.createCheckout(
                    Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":[{\"id\":\"sku_missing\",\"quantity\":1}]}"))));
            assertEquals(422, bad.status());
            assertEquals("item_not_found", bad.code());
            assertNotNull(bad.requestId());
            assertFalse(bad.retryable());
            assertTrue(bad.getMessage().contains(bad.requestId()));

            CredenceException unauth = assertThrows(CredenceException.class, () -> CredenceClient.builder(url(app)).apiKey("nope").retry(RetryPolicy.none()).build().getCheckout("cs_x"));
            assertEquals(401, unauth.status());
            assertEquals("authentication_error", unauth.type());

            CredenceException missing = assertThrows(CredenceException.class, () -> agent.getCheckout("cs_unknown"));
            assertEquals(404, missing.status());
        }
    }

    @Test
    void signedRequestsAreAcceptedAndUnsignedOnesRefused() throws Exception {
        try (App app = sandbox()) {
            Sandbox.Onboarding ob = Sandbox.onboard(url(app));
            Identities.Issued strict = app.identities.issue(Identities.Kind.AGENT_PLATFORM, ob.merchantId(), true);
            CredenceClient signed = CredenceClient.builder(url(app)).apiKey(strict.apiKey()).signingSecret(strict.identity().signingSecret()).build();
            CredenceClient unsigned = CredenceClient.builder(url(app)).apiKey(strict.apiKey()).retry(RetryPolicy.none()).build();
            assertEquals("not_ready_for_payment", signed.createCheckout(cart(1)).status());
            CredenceException e = assertThrows(CredenceException.class, () -> unsigned.createCheckout(cart(1)));
            assertEquals(401, e.status());
            assertEquals("invalid_signature", e.code());
        }
    }

    @Test
    void webhooksArriveSignedAndVerifyWithTheSdk() throws Exception {
        BlockingQueue<Object[]> received = new LinkedBlockingQueue<>();
        HttpServer receiver = HttpServer.create(new InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0), 0);
        receiver.createContext("/hook", ex -> {
            try (ex) {
                received.add(new Object[] {ex.getRequestHeaders().getFirst("Credence-Signature"), ex.getRequestBody().readAllBytes()});
                ex.sendResponseHeaders(204, -1);
            }
        });
        receiver.start();
        try (App app = sandbox()) {
            Sandbox.Onboarding ob = Sandbox.onboard(url(app));
            CredenceClient agent = CredenceClient.builder(url(app)).apiKey(ob.agentApiKey()).build();
            CredenceClient admin = CredenceClient.builder(url(app)).apiKey(ob.adminApiKey()).build();
            String secret = "whsec_0123456789abcdef0123456789";
            admin.registerWebhook("http://127.0.0.1:" + receiver.getAddress().getPort() + "/hook", secret);

            Checkout.CheckoutSession s = agent.updateCheckout(agent.createCheckout(cart(1)).id(), ship());
            agent.completeCheckout(s.id(), complete(agent.delegatePayment(delegation(s.id(), ob.merchantId(), s.totalAmount(), "4242424242424242")).id()));

            Object[] hit = received.poll(10, TimeUnit.SECONDS);
            assertNotNull(hit, "the dispatcher should deliver within its 1s tick");
            byte[] body = (byte[]) hit[1];
            WebhookVerifier.Event ev = WebhookVerifier.verify(secret.getBytes(StandardCharsets.UTF_8), (String) hit[0], body, Clock.systemUTC(), Duration.ofMinutes(5));
            assertEquals("order_created", ev.type());
            assertEquals(s.id(), ev.data().get("checkout_session_id"));
            byte[] tampered = new String(body, StandardCharsets.UTF_8).replace("order_created", "order_refunded").getBytes(StandardCharsets.UTF_8);
            assertThrows(WebhookVerifier.SignatureException.class, () -> WebhookVerifier.verify(secret.getBytes(StandardCharsets.UTF_8), (String) hit[0], tampered, Clock.systemUTC(), Duration.ofMinutes(5)));
            assertThrows(WebhookVerifier.SignatureException.class, () -> WebhookVerifier.verify("wrong-secret-wrong-secret!!".getBytes(StandardCharsets.UTF_8), (String) hit[0], body, Clock.systemUTC(), Duration.ofMinutes(5)));
        } finally {
            receiver.stop(0);
        }
    }

    // ------------------------------------------------------------------ retry behaviour on the wire

    @Test
    void retriesReuseTheIdempotencyKeyAndStopOnSuccess() throws Exception {
        try (Scripted srv = new Scripted(List.of(reply(503, ERR_503), reply(503, ERR_503), reply(201, OK_DELEGATE)))) {
            List<Long> delays = new ArrayList<>();
            CredenceClient c = CredenceClient.builder(srv.url()).apiKey("k").sleeper(delays::add).build();
            DelegatedPayment.Response r = c.delegatePayment(delegation("cs_1", "m", 100, "4242424242424242"));
            assertEquals("vt_1", r.id());
            assertEquals(3, srv.seen.size());
            String key = srv.seen.get(0).headers().get("idempotency-key");
            assertNotNull(key);
            assertEquals(key, srv.seen.get(1).headers().get("idempotency-key"));
            assertEquals(key, srv.seen.get(2).headers().get("idempotency-key"), "a retry is the same logical request");
            assertEquals(2, delays.size());
            assertTrue(delays.get(0) <= 200 && delays.get(1) <= 400, "backoff is bounded: " + delays);
        }
    }

    @Test
    void retryAfterIsHonouredAndClientErrorsAreNotRetried() throws Exception {
        try (Scripted srv = new Scripted(List.of(reply(429, "{\"type\":\"rate_limit_exceeded\",\"code\":\"rate_limit_exceeded\",\"message\":\"slow down\"}", "Retry-After", "2"), reply(201, OK_DELEGATE)))) {
            List<Long> delays = new ArrayList<>();
            CredenceClient c = CredenceClient.builder(srv.url()).apiKey("k").sleeper(delays::add).build();
            c.delegatePayment(delegation("cs_1", "m", 100, "4242424242424242"));
            assertEquals(List.of(2000L), delays);
        }
        try (Scripted srv = new Scripted(List.of(reply(400, "{\"type\":\"invalid_request\",\"code\":\"invalid_request\",\"message\":\"bad\",\"param\":\"$.x\"}")))) {
            List<Long> delays = new ArrayList<>();
            CredenceClient c = CredenceClient.builder(srv.url()).apiKey("k").sleeper(delays::add).build();
            CredenceException e = assertThrows(CredenceException.class, () -> c.delegatePayment(delegation("cs_1", "m", 100, "4242424242424242")));
            assertEquals("$.x", e.param());
            assertEquals(1, srv.seen.size(), "a 400 is never retried");
            assertTrue(delays.isEmpty());
        }
    }

    @Test
    void retryBudgetIsBoundedAndTheFinalErrorIsReported() throws Exception {
        try (Scripted srv = new Scripted(List.of(reply(503, ERR_503)))) {
            CredenceClient c = CredenceClient.builder(srv.url()).apiKey("k").sleeper(ms -> { }).build();
            CredenceException e = assertThrows(CredenceException.class, () -> c.getCheckout("cs_1"));
            assertEquals(503, e.status());
            assertTrue(e.retryable());
            assertEquals(4, srv.seen.size());
        }
    }

    @Test
    void unreachableServersBecomeNetworkErrorsAfterRetries() {
        List<Long> delays = new ArrayList<>();
        CredenceClient c = CredenceClient.builder("http://127.0.0.1:1").apiKey("k").sleeper(delays::add).build();
        CredenceException e = assertThrows(CredenceException.class, () -> c.getCheckout("cs_1"));
        assertEquals(0, e.status());
        assertEquals("network_error", e.code());
        assertTrue(e.retryable());
        assertEquals(3, delays.size());
    }

    @Test
    void aGarbageSuccessBodyIsAClearErrorNotACrash() throws Exception {
        try (Scripted srv = new Scripted(List.of(reply(200, "<html>captive portal</html>")))) {
            CredenceClient c = CredenceClient.builder(srv.url()).apiKey("k").retry(RetryPolicy.none()).build();
            CredenceException e = assertThrows(CredenceException.class, () -> c.getCheckout("cs_1"));
            assertEquals("bad_response", e.code());
        }
    }

    @Test
    void webhookVerifierRejectsStaleAndMalformedSignatures() {
        byte[] secret = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        byte[] body = "{\"id\":\"evt_1\",\"type\":\"order_created\",\"created_at\":\"2026-12-01T12:00:00Z\",\"data\":{}}".getBytes(StandardCharsets.UTF_8);
        long t = Instant.parse("2026-12-01T12:00:00Z").getEpochSecond();
        String header = dev.credence.protocol.sign.Signing.webhookSignature(secret, t, body);
        Clock fixed = Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), java.time.ZoneOffset.UTC);
        assertEquals("evt_1", WebhookVerifier.verify(secret, header, body, fixed, Duration.ofMinutes(5)).id());
        Clock later = Clock.fixed(Instant.parse("2026-12-01T13:00:00Z"), java.time.ZoneOffset.UTC);
        assertThrows(WebhookVerifier.SignatureException.class, () -> WebhookVerifier.verify(secret, header, body, later, Duration.ofMinutes(5)));
        assertThrows(WebhookVerifier.SignatureException.class, () -> WebhookVerifier.verify(secret, "nonsense", body, fixed, Duration.ofMinutes(5)));
        assertThrows(WebhookVerifier.SignatureException.class, () -> WebhookVerifier.verify(secret, null, body, fixed, Duration.ofMinutes(5)));
    }
}
