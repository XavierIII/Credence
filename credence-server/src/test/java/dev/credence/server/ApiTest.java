package dev.credence.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.mandate.Constraints;
import dev.credence.protocol.mandate.Jose;
import dev.credence.protocol.mandate.Mandates;
import dev.credence.protocol.mandate.MerchantAuth;
import dev.credence.protocol.mandate.SdJwt;
import dev.credence.protocol.sign.Signing;
import dev.credence.server.http.Req;
import dev.credence.server.http.Resp;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Log;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class ApiTest {
    final TestClock clock = new TestClock(Instant.parse("2026-12-01T12:00:00Z"));
    final List<String> logs = new ArrayList<>();
    final App app;
    final String agentKey, adminKey, merchant;

    ApiTest() { this(Map.of()); }

    ApiTest(Map<String, String> env) {
        app = new App(Config.fromEnv(env), clock, new Log(clock, logs::add));
        Map<String, Object> o = json(call("POST", "/v1/sandbox/onboard", null, null, Map.of()));
        agentKey = (String) o.get("agent_api_key");
        adminKey = (String) o.get("admin_api_key");
        merchant = (String) o.get("merchant_id");
    }

    // ------------------------------------------------------------------ plumbing

    Resp call(String method, String path, String key, String body, Map<String, String> headers) {
        Map<String, String> h = new HashMap<>(headers);
        if (key != null) h.put("Authorization", "Bearer " + key);
        if (body != null && !h.containsKey("Content-Type")) h.put("Content-Type", "application/json");
        return app.api.handle(Req.of(method, path, h, body == null ? null : body.getBytes(StandardCharsets.UTF_8)));
    }

    Resp post(String path, String key, String body) {
        return call("POST", path, key, body, Map.of("Idempotency-Key", UUID.randomUUID().toString()));
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> json(Resp r) { return (Map<String, Object>) Json.parse(r.body()); }

    Checkout.CheckoutSession parse(Resp r) { return Checkout.CheckoutSession.fromJson(JObj.of(Json.parse(r.body()), "$")); }

    static final String CREATE = "{\"items\":[{\"id\":\"sku_tee\",\"quantity\":2}]}";
    static final String UPDATE = "{\"buyer\":" + Fixture.BUYER + ",\"fulfillment_address\":" + Fixture.ADDR + ",\"fulfillment_option_id\":\"ship_standard\"}";

    String delegateBody(String sessionId, long max, String pan) {
        return "{\"payment_method\":{\"type\":\"card\",\"card_number_type\":\"fpan\",\"number\":\"" + pan + "\",\"exp_month\":\"12\",\"exp_year\":\"2030\",\"cvc\":\"123\",\"metadata\":{}},"
                + "\"allowance\":{\"reason\":\"one_time\",\"max_amount\":" + max + ",\"currency\":\"usd\",\"checkout_session_id\":\"" + sessionId + "\",\"merchant_id\":\"" + merchant
                + "\",\"expires_at\":\"" + clock.instant().plus(Duration.ofMinutes(30)) + "\"},\"risk_signals\":[],\"metadata\":{}}";
    }

    /** create + update, returns the ready session */
    Checkout.CheckoutSession readySession() {
        Resp c = post("/checkout_sessions", agentKey, CREATE);
        assertEquals(201, c.status(), c.bodyText());
        String id = (String) json(c).get("id");
        Resp u = call("POST", "/checkout_sessions/" + id, agentKey, UPDATE, Map.of());
        assertEquals(200, u.status(), u.bodyText());
        return parse(u);
    }

    String token(String sessionId, long max, String pan) {
        Resp r = post("/agentic_commerce/delegate_payment", agentKey, delegateBody(sessionId, max, pan));
        assertEquals(201, r.status(), r.bodyText());
        return (String) json(r).get("id");
    }

    static String completeBody(String token) { return "{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"}}"; }

    // ------------------------------------------------------------------ the golden path, over the wire contract

    @Test
    void zeroToFirstTransactionThroughTheHttpContract() {
        Checkout.CheckoutSession s = readySession();
        assertEquals("ready_for_payment", s.status());
        String t = token(s.id(), s.totalAmount(), "4242424242424242");
        Resp done = post("/checkout_sessions/" + s.id() + "/complete", agentKey, completeBody(t));
        assertEquals(200, done.status(), done.bodyText());
        Checkout.CheckoutSession c = parse(done);
        assertEquals("completed", c.status());
        assertEquals("confirmed", c.order().status());
        assertNotNull(done.headers().get("Request-Id"));
        assertEquals("no-store", done.headers().get("Cache-Control"));
        assertTrue(app.metrics.get("checkout_completed_total", "result", "approved") == 1);
        assertEquals(1, app.psp.authorizationsCreated());
    }

    // ------------------------------------------------------------------ errors are predictable

    @Test
    void authenticationAuthorizationAndRoutingErrors() {
        assertEquals(401, call("GET", "/checkout_sessions/x", null, null, Map.of()).status());
        Resp bad = call("GET", "/checkout_sessions/x", "ck_test_agent_nope", null, Map.of());
        assertEquals(401, bad.status());
        assertEquals("authentication_error", json(bad).get("type"));
        assertEquals("Bearer realm=\"credence\"", bad.headers().get("WWW-Authenticate"));
        assertEquals(403, post("/checkout_sessions", adminKey, CREATE).status(), "admin key cannot create checkouts");
        assertEquals(403, call("GET", "/v1/reports/transactions", agentKey, null, Map.of()).status());
        assertEquals(404, call("GET", "/nope", agentKey, null, Map.of()).status());
        Resp m = call("DELETE", "/checkout_sessions", agentKey, null, Map.of());
        assertEquals(405, m.status());
        assertEquals("POST", m.headers().get("Allow"));
        Resp notFound = call("GET", "/checkout_sessions/cs_nope", agentKey, null, Map.of());
        assertEquals(404, notFound.status());
    }

    @Test
    void malformedRequestsGetPrecisePointers() {
        Resp r = post("/checkout_sessions", agentKey, "{\"items\":[{\"id\":\"sku_tee\",\"quantity\":0}]}");
        assertEquals(400, r.status());
        Map<String, Object> e = json(r);
        assertEquals("invalid_request", e.get("type"));
        assertEquals("$.items[0].quantity", e.get("param"));

        assertEquals(400, post("/checkout_sessions", agentKey, "{not json").status());
        assertEquals(400, post("/checkout_sessions", agentKey, "{\"items\":[{\"id\":\"a\",\"quantity\":1,\"quantity\":2}]}").status(), "duplicate keys are rejected, not last-one-wins");
        assertEquals(400, post("/checkout_sessions", agentKey, "").status());
        Resp ct = call("POST", "/checkout_sessions", agentKey, CREATE, Map.of("Content-Type", "text/plain", "Idempotency-Key", "k1"));
        assertEquals(415, ct.status());
        Resp big = call("POST", "/checkout_sessions", agentKey, "x".repeat(1_100_000), Map.of("Idempotency-Key", "k2"));
        assertEquals(413, big.status());
        // Unknown fields are ignored (forward compatibility), unknown items are a 422.
        assertEquals(201, post("/checkout_sessions", agentKey, "{\"items\":[{\"id\":\"sku_tee\",\"quantity\":1}],\"future_field\":{\"x\":1}}").status());
        Resp unk = post("/checkout_sessions", agentKey, "{\"items\":[{\"id\":\"sku_zzz\",\"quantity\":1}]}");
        assertEquals(422, unk.status());
        assertEquals("item_not_found", json(unk).get("code"));
    }

    @Test
    void requestIdIsEchoedWhenSafeAndReplacedWhenNot() {
        assertEquals("abc-123", call("GET", "/healthz", null, null, Map.of("Request-Id", "abc-123")).headers().get("Request-Id"));
        String replaced = call("GET", "/healthz", null, null, Map.of("Request-Id", "bad id with spaces\nand newline")).headers().get("Request-Id");
        assertTrue(replaced.startsWith("req_"));
    }

    // ------------------------------------------------------------------ idempotency

    @Test
    void idempotencyKeysReplayRejectMismatchesAndAreRequiredWhereMoneyMoves() {
        assertEquals(400, call("POST", "/checkout_sessions", agentKey, CREATE, Map.of()).status());
        assertEquals("idempotency_key_required", json(call("POST", "/checkout_sessions", agentKey, CREATE, Map.of())).get("code"));

        Map<String, String> k = Map.of("Idempotency-Key", "create-1");
        Resp a = call("POST", "/checkout_sessions", agentKey, CREATE, k);
        Resp b = call("POST", "/checkout_sessions", agentKey, CREATE, k);
        assertEquals(201, a.status());
        assertEquals(json(a).get("id"), json(b).get("id"), "replay returns the original session, not a second one");
        assertEquals("true", b.headers().get("Idempotent-Replayed"));
        assertNull(a.headers().get("Idempotent-Replayed"));

        Resp c = call("POST", "/checkout_sessions", agentKey, "{\"items\":[{\"id\":\"sku_socks\",\"quantity\":1}]}", k);
        assertEquals(422, c.status());
        assertEquals("idempotency_key_reused", json(c).get("code"));
    }

    @Test
    void completeIsSafelyRetriableOverHttp() {
        Checkout.CheckoutSession s = readySession();
        String t = token(s.id(), s.totalAmount(), "4242424242424242");
        Map<String, String> k = Map.of("Idempotency-Key", "complete-1");
        Resp a = call("POST", "/checkout_sessions/" + s.id() + "/complete", agentKey, completeBody(t), k);
        Resp b = call("POST", "/checkout_sessions/" + s.id() + "/complete", agentKey, completeBody(t), k);
        assertEquals(200, a.status());
        assertEquals(a.bodyText(), b.bodyText());
        // A brand new key for the same checkout is also safe: the domain returns the existing order.
        Resp c = post("/checkout_sessions/" + s.id() + "/complete", agentKey, completeBody(t));
        assertEquals(json(a).get("order"), json(c).get("order"));
        assertEquals(1, app.psp.authorizationsCreated());
    }

    @Test
    void anotherIdentitiesIdempotencyKeyIsAnotherNamespace() {
        Map<String, String> k = Map.of("Idempotency-Key", "shared-key");
        Resp a = call("POST", "/checkout_sessions", agentKey, CREATE, k);
        Map<String, Object> other = json(call("POST", "/v1/sandbox/onboard", null, null, Map.of()));
        Resp b = call("POST", "/checkout_sessions", (String) other.get("agent_api_key"), CREATE, k);
        assertEquals(201, b.status());
        assertFalse(json(a).get("id").equals(json(b).get("id")));
    }

    // ------------------------------------------------------------------ rate limiting and signatures

    @Test
    void rateLimitReturns429WithRetryAfter() {
        ApiTest t = new ApiTest(Map.of("CREDENCE_RATE_BURST", "3", "CREDENCE_RATE_PER_SECOND", "0.01"));
        int limited = 0;
        Resp last = null;
        for (int i = 0; i < 10; i++) {
            last = t.call("GET", "/healthz", null, null, Map.of());
            if (last.status() == 429) { limited++; break; }
        }
        assertTrue(limited > 0);
        assertEquals("rate_limit_exceeded", json(last).get("type"));
        assertNotNull(last.headers().get("Retry-After"));
    }

    @Test
    void signedIdentitiesMustSignEveryRequest() {
        var issued = app.identities.issue(dev.credence.server.domain.Identities.Kind.AGENT_PLATFORM, merchant, true);
        String key = issued.apiKey();
        byte[] secret = issued.identity().signingSecret();
        String body = CREATE;
        String ts = clock.instant().toString();
        String sig = Signing.signRequest(secret, ts, body.getBytes(StandardCharsets.UTF_8));

        assertEquals(401, call("POST", "/checkout_sessions", key, body, Map.of("Idempotency-Key", "s1")).status(), "unsigned");
        assertEquals(201, call("POST", "/checkout_sessions", key, body, Map.of("Idempotency-Key", "s2", "Timestamp", ts, "Signature", sig)).status());
        assertEquals("invalid_signature", json(call("POST", "/checkout_sessions", key, body.replace("2", "3"), Map.of("Idempotency-Key", "s3", "Timestamp", ts, "Signature", sig))).get("code"), "tampered body");
        clock.advance(Duration.ofMinutes(10));
        assertEquals(401, call("POST", "/checkout_sessions", key, body, Map.of("Idempotency-Key", "s4", "Timestamp", ts, "Signature", sig)).status(), "stale timestamp");
    }

    // ------------------------------------------------------------------ discovery and merchant authorization

    @Test
    void ucpProfilePublishesTheKeyThatVerifiesMerchantAuthorization() {
        Map<String, Object> profile = json(call("GET", "/.well-known/ucp", null, null, Map.of("Host", "shop.test")));
        @SuppressWarnings("unchecked") List<Map<String, Object>> keys = (List<Map<String, Object>>) profile.get("signing_keys");
        String kid = (String) keys.get(0).get("kid");
        PublicKey pub;
        try { pub = Jose.fromJwk(keys.get(0)); } catch (Jose.JoseException e) { throw new AssertionError(e); }
        assertEquals("http://shop.test/checkout_sessions", ((Map<?, ?>) ((List<?>) ((Map<?, ?>) profile.get("ucp")).get("capabilities")).get(0)).get("endpoint"));

        Resp r = post("/checkout_sessions", agentKey, CREATE);
        Map<String, Object> session = json(r);
        @SuppressWarnings("unchecked") Map<String, Object> ap2 = (Map<String, Object>) session.remove("ap2");
        String jws = (String) ap2.get("merchant_authorization");
        assertEquals(MerchantAuth.Result.VALID, MerchantAuth.verify(session, jws, k -> k.equals(kid) ? pub : null));
        // An intermediary that lowers the price invalidates the merchant's signature.
        @SuppressWarnings("unchecked") List<Map<String, Object>> totals = (List<Map<String, Object>>) session.get("totals");
        totals.get(totals.size() - 1).put("amount", 1L);
        assertEquals(MerchantAuth.Result.BAD_SIGNATURE, MerchantAuth.verify(session, jws, k -> pub));
    }

    // ------------------------------------------------------------------ AP2 mandates end to end over the wire

    @Test
    void mandateBackedCheckoutWorksFromJsonOnTheWire() {
        KeyPair user = Jose.generateKeyPair();
        KeyPair agent = Jose.generateKeyPair();
        Resp trust = call("PUT", "/v1/trusted_user_keys", adminKey, Json.write(Map.of("jwk", Jose.toJwk(user.getPublic()))), Map.of());
        assertEquals(200, trust.status(), trust.bodyText());

        Checkout.CheckoutSession s = readySession(); // parsed from the server's JSON, exactly what a remote agent would hold
        String token = token(s.id(), s.totalAmount(), "4242424242424242");
        SdJwt.Issued oc = Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, user, agent.getPublic(),
                List.of(Constraints.allowedMerchants(merchant), Constraints.lineItems(Map.of("sku_tee", 5L))), clock.instant(), Duration.ofHours(1));
        SdJwt.Issued op = Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, user, agent.getPublic(),
                List.of(Constraints.maxAmount("usd", 10_000), Constraints.allowedPayees(merchant), Constraints.budget("usd", 50_000)), clock.instant(), Duration.ofHours(1));
        String ck = Mandates.closeCheckout(oc, agent.getPrivate(), s, merchant, "credence-merchant", "wire-nonce-1", clock.instant());
        String pm = Mandates.closePayment(op, agent.getPrivate(), s, merchant, token, "credence-merchant", "wire-nonce-2", clock.instant());
        Resp done = post("/checkout_sessions/" + s.id() + "/complete", agentKey,
                "{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"},\"ap2\":{\"checkout_mandate\":\"" + ck + "\",\"payment_mandate\":\"" + pm + "\"}}");
        assertEquals(200, done.status(), done.bodyText());
        assertEquals("completed", json(done).get("status"));

        // The evidence endpoint shows the mandate verification, and the report counts it as mandate-backed.
        Resp ev = call("GET", "/checkout_sessions/" + s.id() + "/evidence", agentKey, null, Map.of());
        assertTrue(ev.bodyText().contains("mandates_verified"));
        @SuppressWarnings("unchecked") Map<String, Object> summary = (Map<String, Object>) json(call("GET", "/v1/reports/transactions", adminKey, null, Map.of())).get("summary");
        assertEquals(10_000L, summary.get("mandate_backed_share_bps"));
    }

    @Test
    void anUntrustedUserKeyIsRejectedAsAMessageNotACharge() {
        KeyPair mallory = Jose.generateKeyPair();
        KeyPair agent = Jose.generateKeyPair();
        Checkout.CheckoutSession s = readySession();
        String token = token(s.id(), s.totalAmount(), "4242424242424242");
        SdJwt.Issued oc = Mandates.issueOpen(Mandates.VCT_CHECKOUT_OPEN, mallory, agent.getPublic(), List.of(Constraints.allowedMerchants(merchant)), clock.instant(), Duration.ofHours(1));
        SdJwt.Issued op = Mandates.issueOpen(Mandates.VCT_PAYMENT_OPEN, mallory, agent.getPublic(), List.of(Constraints.maxAmount("usd", 10_000)), clock.instant(), Duration.ofHours(1));
        String ck = Mandates.closeCheckout(oc, agent.getPrivate(), s, merchant, "credence-merchant", "n-aaaaaaaa", clock.instant());
        String pm = Mandates.closePayment(op, agent.getPrivate(), s, merchant, token, "credence-merchant", "n-bbbbbbbb", clock.instant());
        Resp done = post("/checkout_sessions/" + s.id() + "/complete", agentKey,
                "{\"payment_data\":{\"token\":\"" + token + "\",\"provider\":\"credence\"},\"ap2\":{\"checkout_mandate\":\"" + ck + "\",\"payment_mandate\":\"" + pm + "\"}}");
        assertEquals(200, done.status());
        assertTrue(done.bodyText().contains("mandate_invalid_signature"));
        assertEquals(0, app.psp.authorizationsCreated());
    }

    // ------------------------------------------------------------------ merchant operations

    @Test
    void reviewReportsAndWebhookAdministration() {
        Resp created = post("/checkout_sessions", agentKey, "{\"items\":[{\"id\":\"sku_laptop\",\"quantity\":1}]}");
        String id = (String) json(created).get("id");
        call("POST", "/checkout_sessions/" + id, agentKey, UPDATE, Map.of());
        String t = token(id, 200_000, "4242424242424242");
        Map<String, Object> held = json(post("/checkout_sessions/" + id + "/complete", agentKey, completeBody(t)));
        assertEquals("manual_review", ((Map<?, ?>) held.get("order")).get("status"));

        assertEquals(403, post("/checkout_sessions/" + id + "/review", agentKey, "{\"decision\":\"approve\"}").status());
        assertEquals(400, post("/checkout_sessions/" + id + "/review", adminKey, "{\"decision\":\"maybe\"}").status());
        Resp ok = post("/checkout_sessions/" + id + "/review", adminKey, "{\"decision\":\"approve\"}");
        assertEquals(200, ok.status(), ok.bodyText());
        assertEquals("confirmed", ((Map<?, ?>) json(ok).get("order")).get("status"));

        Map<String, Object> report = json(call("GET", "/v1/reports/transactions", adminKey, null, Map.of()));
        assertEquals(Boolean.TRUE, report.get("evidence_chain_valid"));

        assertEquals(400, call("PUT", "/v1/webhook_endpoint", adminKey, "{\"url\":\"https://169.254.169.254/x\",\"secret\":\"0123456789abcdef0123\"}", Map.of()).status());
        assertEquals(200, call("PUT", "/v1/webhook_endpoint", adminKey, "{\"url\":\"https://hooks.example.com/credence\",\"secret\":\"0123456789abcdef0123\"}", Map.of()).status());
        Resp events = call("GET", "/v1/webhook_events", adminKey, null, Map.of());
        assertTrue(events.bodyText().contains("order_review_required"));
        assertTrue(events.bodyText().contains("order_created"));
    }

    @Test
    void tenantsCannotSeeEachOther() {
        Map<String, Object> other = json(call("POST", "/v1/sandbox/onboard", null, null, Map.of()));
        Resp mine = post("/checkout_sessions", agentKey, CREATE);
        String id = (String) json(mine).get("id");
        assertEquals(404, call("GET", "/checkout_sessions/" + id, (String) other.get("agent_api_key"), null, Map.of()).status());
        assertEquals(404, call("GET", "/checkout_sessions/" + id + "/evidence", (String) other.get("admin_api_key"), null, Map.of()).status());
        @SuppressWarnings("unchecked") Map<String, Object> summary = (Map<String, Object>) json(call("GET", "/v1/reports/transactions", (String) other.get("admin_api_key"), null, Map.of())).get("summary");
        assertEquals(0L, summary.get("sessions"));
    }

    // ------------------------------------------------------------------ machine payments over the wire

    @Test
    void mppEndpointChargesOnceAndReturnsAReceipt() {
        Resp challenge = call("GET", "/mpp/market-snapshot", null, null, Map.of());
        assertEquals(402, challenge.status());
        assertEquals("application/problem+json", challenge.headers().get("Content-Type"));
        Map<String, String> ch = new LinkedHashMap<>();
        Matcher m = Pattern.compile("(\\w+)=\"([^\"]*)\"").matcher(challenge.headers().get("WWW-Authenticate"));
        while (m.find()) ch.put(m.group(1), m.group(2));

        // The MPP resource belongs to the default sandbox merchant, so the payer's allowance names that merchant.
        String body = delegateBody(ch.get("id"), 25, "4242424242424242").replace("\"merchant_id\":\"" + merchant + "\"", "\"merchant_id\":\"m_sandbox\"");
        String token = (String) json(post("/agentic_commerce/delegate_payment", agentKey, body)).get("id");
        Map<String, Object> cred = new LinkedHashMap<>();
        cred.put("challenge", new LinkedHashMap<String, Object>(ch));
        cred.put("payload", Map.of("token", token));
        String header = "Payment " + Signing.b64url(Json.canonical(cred).getBytes(StandardCharsets.UTF_8));
        Resp paid = call("GET", "/mpp/market-snapshot", null, null, Map.of("Authorization", header));
        assertEquals(200, paid.status(), paid.bodyText());
        assertNotNull(paid.headers().get("Payment-Receipt"));
        assertEquals(402, call("GET", "/mpp/market-snapshot", null, null, Map.of("Authorization", header)).status());
        assertEquals(1, app.psp.authorizationsCreated());
    }

    // ------------------------------------------------------------------ operations

    @Test
    void metricsAreLowCardinalityAndHealthEndpointsWork() {
        readySession();
        call("GET", "/checkout_sessions/cs_some_unique_id_123", agentKey, null, Map.of());
        String m = call("GET", "/metrics", null, null, Map.of()).bodyText();
        assertTrue(m.contains("http_requests_total{route=\"/checkout_sessions\",method=\"POST\",status=\"2xx\"}"), m);
        assertTrue(m.contains("route=\"/checkout_sessions/{id}\""));
        assertFalse(m.contains("cs_some_unique_id_123"), "ids must never appear in metric labels");
        assertTrue(m.contains("http_request_seconds_bucket"));
        assertEquals(200, call("GET", "/readyz", null, null, Map.of()).status());
        app.api.setDraining(true);
        assertEquals(503, call("GET", "/readyz", null, null, Map.of()).status());
        assertEquals(200, call("GET", "/healthz", null, null, Map.of()).status(), "liveness stays green while draining");
    }

    @Test
    void productionHidesSandboxOnboardingAndProtectsMetrics() {
        ApiTest prod = new ApiTest(Map.of("CREDENCE_ENV", "production", "CREDENCE_VAULT_KEY", "v".repeat(32), "CREDENCE_MPP_SECRET", "m".repeat(32))) {};
        // The constructor's onboarding call 404s in production, so no keys exist.
        assertNull(prod.agentKey);
        assertEquals(404, prod.call("POST", "/v1/sandbox/onboard", null, null, Map.of()).status());
        assertEquals(401, prod.call("GET", "/metrics", null, null, Map.of()).status());
    }

    @Test
    void logsNeverContainKeysOrCardNumbers() {
        post("/checkout_sessions", agentKey, "{\"items\":[{\"id\":\"sku_tee\",\"quantity\":1}],\"agent\":{\"id\":\"a\",\"intent_summary\":\"my card is 4242 4242 4242 4242\"}}");
        for (String l : logs) assertFalse(l.contains("4242 4242"), l);
        assertFalse(logs.stream().anyMatch(l -> l.contains(agentKey)), "API keys must never reach the logs");
    }

    @Test
    void unexpectedFailuresAreGenericToTheCallerAndDetailedInTheLog() {
        // A deliberately broken wiring (no checkout service) makes an authenticated, valid request blow up inside the handler.
        var ids = new dev.credence.server.domain.Identities(clock);
        var key = ids.issue(dev.credence.server.domain.Identities.Kind.AGENT_PLATFORM, "m_x", false);
        List<String> lines = new ArrayList<>();
        dev.credence.server.http.Api broken = new dev.credence.server.http.Api(new dev.credence.server.http.Api.Deps(
                app.cfg, clock, null, null, ids, app.evidence, app.webhooks, null, app.metrics, new Log(clock, lines::add),
                new dev.credence.server.platform.RateLimiter(10, 10, 100), Jose.generateKeyPair(), m -> null));
        Resp r = broken.handle(Req.of("POST", "/checkout_sessions", Map.of("Authorization", "Bearer " + key.apiKey(), "Content-Type", "application/json", "Idempotency-Key", "x"), CREATE.getBytes(StandardCharsets.UTF_8)));
        assertEquals(500, r.status());
        Map<String, Object> e = json(r);
        assertEquals("processing_error", e.get("type"));
        assertFalse(r.bodyText().contains("NullPointer"), "no exception class names in responses");
        assertTrue(r.bodyText().contains(r.headers().get("Request-Id")), "the request id is quoted so support can find the log line");
        assertTrue(lines.stream().anyMatch(l -> l.contains("unhandled") && l.contains("NullPointerException")));
        // The failed attempt must not poison the idempotency key: 5xx responses are not cached.
        assertEquals(500, broken.handle(Req.of("POST", "/checkout_sessions", Map.of("Authorization", "Bearer " + key.apiKey(), "Content-Type", "application/json", "Idempotency-Key", "x"), CREATE.getBytes(StandardCharsets.UTF_8))).status());
    }

    // ------------------------------------------------------------------ real sockets

    @Test
    void servesRealHttpThroughTheJdkServer() throws Exception {
        try (App live = new App(Config.sandboxDefaults(), Clock.systemUTC(), new Log(Clock.systemUTC(), s -> { })).start(0, true)) {
            HttpClient c = HttpClient.newHttpClient();
            String base = "http://127.0.0.1:" + live.port();
            HttpResponse<String> health = c.send(HttpRequest.newBuilder(URI.create(base + "/healthz")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, health.statusCode());
            assertTrue(health.headers().firstValue("Request-Id").isPresent());

            HttpResponse<String> onboard = c.send(HttpRequest.newBuilder(URI.create(base + "/v1/sandbox/onboard")).POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(201, onboard.statusCode());
            @SuppressWarnings("unchecked") Map<String, Object> o = (Map<String, Object>) Json.parse(onboard.body());
            HttpResponse<String> created = c.send(HttpRequest.newBuilder(URI.create(base + "/checkout_sessions"))
                    .header("Authorization", "Bearer " + o.get("agent_api_key")).header("Content-Type", "application/json").header("Idempotency-Key", "wire-1")
                    .POST(HttpRequest.BodyPublishers.ofString(CREATE)).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(201, created.statusCode(), created.body());

            HttpResponse<String> huge = c.send(HttpRequest.newBuilder(URI.create(base + "/checkout_sessions"))
                    .header("Authorization", "Bearer " + o.get("agent_api_key")).header("Content-Type", "application/json").header("Idempotency-Key", "wire-2")
                    .POST(HttpRequest.BodyPublishers.ofString("x".repeat(1_200_000))).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(413, huge.statusCode());
            assertEquals(404, c.send(HttpRequest.newBuilder(URI.create(base + "/nope")).build(), HttpResponse.BodyHandlers.ofString()).statusCode());
        }
    }
}
