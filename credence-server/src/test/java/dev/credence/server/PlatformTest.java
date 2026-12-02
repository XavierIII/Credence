package dev.credence.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.sign.Signing;
import dev.credence.server.domain.Gateway;
import dev.credence.server.domain.Identities;
import dev.credence.server.domain.MppService;
import dev.credence.server.domain.ResilientGateway;
import dev.credence.server.domain.Webhooks;
import dev.credence.server.platform.CircuitBreaker;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Log;
import dev.credence.server.platform.Metrics;
import dev.credence.server.platform.RateLimiter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class PlatformTest {
    private static ApiException fails(Runnable r) { return assertThrows(ApiException.class, r::run); }

    // ------------------------------------------------------------------ vault

    private static String delegateJson(String pan, String extraSignal, String expYear, String cardType, String expiresAt) {
        return "{\"payment_method\":{\"type\":\"card\",\"card_number_type\":\"" + cardType + "\",\"number\":\"" + pan + "\",\"exp_month\":\"12\",\"exp_year\":\""
                + expYear + "\",\"cvc\":\"123\",\"metadata\":{}},\"allowance\":{\"reason\":\"one_time\",\"max_amount\":5000,\"currency\":\"usd\","
                + "\"checkout_session_id\":\"cs_1\",\"merchant_id\":\"m_sandbox\",\"expires_at\":\"" + expiresAt + "\"},\"risk_signals\":[" + extraSignal + "],\"metadata\":{}}";
    }

    @Test
    void vaultNeverHoldsTheCardInTheClearAndRejectsBadCredentials() {
        Fixture f = new Fixture();
        String soon = f.clock.instant().plus(Duration.ofMinutes(10)).toString();
        String id = f.vault.store("idn_x", DelegatedPayment.Request.fromJson(JObj.parse(delegateJson("4242424242424242", "", "2030", "fpan", soon)))).id();
        assertTrue(id.startsWith("vt_"));
        String sealed = new String(f.vault.sealedPanForTest(id), StandardCharsets.ISO_8859_1);
        assertFalse(sealed.contains("4242424242424242"));

        assertEquals("invalid_card", fails(() -> f.vault.store("i", DelegatedPayment.Request.fromJson(JObj.parse(delegateJson("4242424242424241", "", "2030", "fpan", soon))))).error().code());
        assertEquals("invalid_card", fails(() -> f.vault.store("i", DelegatedPayment.Request.fromJson(JObj.parse(delegateJson("4242424242424242", "", "2020", "fpan", soon))))).error().code());
        assertEquals("invalid_card", fails(() -> f.vault.store("i", DelegatedPayment.Request.fromJson(JObj.parse(delegateJson("4242424242424242", "", "2030", "network_token", soon))))).error().code());
        String far = f.clock.instant().plus(Duration.ofHours(25)).toString();
        assertEquals("invalid_allowance", fails(() -> f.vault.store("i", DelegatedPayment.Request.fromJson(JObj.parse(delegateJson("4242424242424242", "", "2030", "fpan", far))))).error().code());
        String past = f.clock.instant().minusSeconds(1).toString();
        assertEquals("invalid_allowance", fails(() -> f.vault.store("i", DelegatedPayment.Request.fromJson(JObj.parse(delegateJson("4242424242424242", "", "2030", "fpan", past))))).error().code());
        String blocked = "{\"type\":\"card_testing\",\"score\":9,\"action\":\"blocked\"}";
        ApiException b = fails(() -> f.vault.store("i", DelegatedPayment.Request.fromJson(JObj.parse(delegateJson("4242424242424242", blocked, "2030", "fpan", soon)))));
        assertEquals(403, b.status());
        assertEquals("risk_blocked", b.error().code());
    }

    @Test
    void tokensOfOtherIdentitiesLookMissing() {
        Fixture f = new Fixture();
        String t = f.token(f.agent, "cs_x", 100, "4242424242424242");
        assertTrue(f.vault.find(t, f.agent.id()).isPresent());
        assertTrue(f.vault.find(t, f.agent2.id()).isEmpty());
    }

    // ------------------------------------------------------------------ webhooks

    @Test
    void webhooksAreSignedAndDeliveredAtLeastOnceWithBackoffThenDeadLettered() {
        Fixture f = new Fixture();
        List<Map<String, String>> seenHeaders = new ArrayList<>();
        List<byte[]> bodies = new ArrayList<>();
        int[] status = {500};
        Webhooks w = new Webhooks(f.clock, (url, h, body) -> { seenHeaders.add(h); bodies.add(body); return status[0]; }, f.metrics, f.log, true);
        byte[] secret = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        w.register("m_sandbox", "http://127.0.0.1:9/hook", secret);
        Webhooks.Event e = w.publish("m_sandbox", "order_created", Map.of("order_id", "ord_1"));

        assertEquals(0, w.dispatchDue(f.clock.instant()));
        assertEquals(1, e.attempts());
        assertEquals(0, w.dispatchDue(f.clock.instant().plusSeconds(29)), "not due before the backoff elapses");
        assertEquals(1, e.attempts());
        status[0] = 200;
        assertEquals(1, w.dispatchDue(f.clock.instant().plusSeconds(30)));
        assertEquals("delivered", e.status());
        assertEquals(0, w.dispatchDue(f.clock.instant().plusSeconds(3600)), "delivered events are not re-sent");

        // The signature header verifies with the shared secret, and a modified body does not.
        String sig = seenHeaders.get(1).get("Credence-Signature");
        Instant now = f.clock.instant().plusSeconds(30);
        assertEquals(Signing.Result.OK, Signing.verifyWebhook(secret, sig, bodies.get(1), now, Duration.ofMinutes(5)));
        assertEquals(Signing.Result.MISMATCH, Signing.verifyWebhook(secret, sig, "{}".getBytes(StandardCharsets.UTF_8), now, Duration.ofMinutes(5)));
        // Same event id on every attempt: consumers dedupe on it.
        assertEquals(Json.parse(bodies.get(0)), Json.parse(bodies.get(0)));
        assertEquals(((Map<?, ?>) Json.parse(bodies.get(0))).get("id"), ((Map<?, ?>) Json.parse(bodies.get(1))).get("id"));

        Webhooks.Event dead = w.publish("m_sandbox", "order_created", Map.of("order_id", "ord_2"));
        status[0] = 503;
        Instant t = f.clock.instant().plusSeconds(100);
        for (int i = 0; i < 12; i++) { w.dispatchDue(t); t = t.plus(Duration.ofHours(2)); }
        assertEquals("dead", dead.status());
        assertEquals(8, dead.attempts());
    }

    @Test
    void webhookEventsWaitWhenNoEndpointIsRegistered() {
        Fixture f = new Fixture();
        Webhooks w = new Webhooks(f.clock, (u, h, b) -> 200, f.metrics, f.log, true);
        Webhooks.Event e = w.publish("m_none", "order_created", Map.of());
        assertEquals(0, w.dispatchDue(f.clock.instant()));
        assertEquals("pending", e.status());
        assertEquals(0, e.attempts());
    }

    @Test
    void webhookUrlsCannotPointAtInternalInfrastructure() {
        for (String bad : new String[] {
            "http://example.com/hook", "https://169.254.169.254/latest/meta-data", "https://10.0.0.5/x", "https://192.168.1.1/x", "https://172.16.0.9/x",
            "https://100.64.0.1/x", "https://[fd00::1]/x", "https://user:pw@example.com/x", "ftp://example.com/x", "not a url", "https:///x"}) {
            assertEquals(400, fails(() -> Webhooks.validateUrl(bad, false)).status(), bad);
        }
        assertEquals(400, fails(() -> Webhooks.validateUrl("http://127.0.0.1:8080/x", false)).status());
        assertEquals(400, fails(() -> Webhooks.validateUrl("https://localhost/x", false)).status());
        Webhooks.validateUrl("https://example.com/hook", false);
        Webhooks.validateUrl("http://127.0.0.1:8080/x", true); // sandbox only
        assertEquals(400, fails(() -> Webhooks.validateUrl("http://169.254.169.254/x", true)).status(), "loopback allowance must not open link-local");
    }

    // ------------------------------------------------------------------ platform pieces

    @Test
    void logsRedactSecretsAndCardShapedNumbers() {
        List<String> lines = new ArrayList<>();
        Log log = new Log(new TestClock(Instant.parse("2026-12-01T12:00:00Z")), lines::add);
        log.info("probe", "token", "vt_abc123", "authorization", "Bearer ck_test", "note", "card 4242 4242 4242 4242 ok", "other", "4242-4242-4242-4242", "amount", 5L, "order", "ord_9");
        String line = lines.get(0);
        assertFalse(line.contains("vt_abc123"));
        assertFalse(line.contains("Bearer"));
        assertFalse(line.contains("4242"));
        assertTrue(line.contains("<pan>"));
        assertTrue(line.contains("\"amount\":5"));
        assertTrue(line.contains("ord_9"));
        assertEquals("probe", ((Map<?, ?>) Json.parse(line)).get("event"));
    }

    @Test
    void rateLimiterRefillsIsolatesKeysAndBoundsMemory() {
        RateLimiter rl = new RateLimiter(3, 1, 100);
        long t0 = 0;
        for (int i = 0; i < 3; i++) assertTrue(rl.tryAcquire("a", t0).allowed());
        RateLimiter.Decision d = rl.tryAcquire("a", t0);
        assertFalse(d.allowed());
        assertEquals(1, d.retryAfterSeconds());
        assertTrue(rl.tryAcquire("b", t0).allowed(), "keys are independent");
        assertTrue(rl.tryAcquire("a", t0 + 1_500_000_000L).allowed());
        assertFalse(rl.tryAcquire("a", t0 + 1_500_000_000L).allowed());
        RateLimiter small = new RateLimiter(2, 100, 10);
        for (int i = 0; i < 1000; i++) small.tryAcquire("k" + i, i * 1_000_000_000L);
        assertTrue(small.size() < 50, "idle buckets are evicted, got " + small.size());
    }

    @Test
    void circuitBreakerOpensProbesOnceAndRecovers() {
        TestClock c = new TestClock(Instant.parse("2026-12-01T12:00:00Z"));
        CircuitBreaker cb = new CircuitBreaker(3, Duration.ofSeconds(10), c);
        for (int i = 0; i < 3; i++) { assertTrue(cb.allow()); cb.failure(); }
        assertEquals(CircuitBreaker.State.OPEN, cb.state());
        assertFalse(cb.allow());
        c.advance(Duration.ofSeconds(11));
        assertTrue(cb.allow(), "first caller after the cool-down is the probe");
        assertFalse(cb.allow(), "everyone else keeps failing fast while the probe is out");
        cb.failure();
        assertEquals(CircuitBreaker.State.OPEN, cb.state());
        c.advance(Duration.ofSeconds(11));
        assertTrue(cb.allow());
        cb.success();
        assertEquals(CircuitBreaker.State.CLOSED, cb.state());
        assertTrue(cb.allow());
    }

    @Test
    void gatewayOutageOpensTheBreakerAndFailsFastWithoutTouchingTheCheckout() {
        Fixture f = new Fixture(g -> g, 1);
        Checkout.CheckoutSession s = f.ready(f.agent, Fixture.TEE2);
        String t = f.token(f.agent, s.id(), 5900, "4000000000000259"); // PSP down: every call times out
        for (int i = 0; i < 5; i++) assertEquals(503, fails(() -> f.svc.complete(f.agent, s.id(), f.completeReq(t))).status());
        assertEquals(503, fails(() -> f.svc.complete(f.agent, s.id(), f.completeReq(t))).status());
        assertEquals(1, f.metrics.get("gateway_calls_total", "op", "authorize", "outcome", "circuit_open"));
        // Breaker-open means the PSP was never asked, so the checkout is open again rather than stuck in COMPLETING.
        assertEquals("ready_for_payment", f.svc.get(f.agent, s.id()).status());
    }

    @Test
    void slowGatewaysAreCutOffAsUnknownNotAssumedFailed() {
        Gateway slow = new Gateway() {
            @Override public Result authorize(AuthRequest r) { try { Thread.sleep(2000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } return Result.approved("late"); }
            @Override public Result capture(String ref, long amount, String key) { return Result.approved(ref); }
            @Override public Result voidAuthorization(String ref, String key) { return Result.approved(ref); }
        };
        TestClock c = new TestClock(Instant.parse("2026-12-01T12:00:00Z"));
        ResilientGateway rg = new ResilientGateway(slow, new CircuitBreaker(10, Duration.ofSeconds(5), c), new Metrics(), Duration.ofMillis(100), 1);
        Gateway.Result r = rg.authorize(new Gateway.AuthRequest("k", new Gateway.Card("4242424242424242", "12", "2030", "fpan", null), 1, "usd", "m", false));
        assertEquals(Gateway.Outcome.UNKNOWN, r.outcome());
    }

    @Test
    void metricsRenderPrometheusText() {
        Metrics m = new Metrics().describe("things_total", "Things.");
        m.inc("things_total", "kind", "a\"b");
        m.inc("things_total", "kind", "a\"b");
        m.observe("lat_seconds", 0.003, "route", "/x");
        m.observe("lat_seconds", 0.3, "route", "/x");
        m.observe("lat_seconds", 30, "route", "/x");
        m.gauge("up", () -> 1);
        String out = m.render();
        assertTrue(out.contains("# HELP things_total Things.\n# TYPE things_total counter\nthings_total{kind=\"a\\\"b\"} 2\n"), out);
        assertTrue(out.contains("lat_seconds_bucket{route=\"/x\",le=\"0.005\"} 1"), out);
        assertTrue(out.contains("lat_seconds_bucket{route=\"/x\",le=\"0.5\"} 2"), out);
        assertTrue(out.contains("lat_seconds_bucket{route=\"/x\",le=\"+Inf\"} 3"), out);
        assertTrue(out.contains("lat_seconds_count{route=\"/x\"} 3"), out);
        assertTrue(out.contains("up 1\n"), out);
    }

    @Test
    void configFailsFastInProductionWithoutSecrets() {
        assertEquals(8080, Config.sandboxDefaults().port());
        assertThrows(IllegalStateException.class, () -> Config.fromEnv(Map.of("CREDENCE_ENV", "production")));
        assertThrows(IllegalArgumentException.class, () -> Config.fromEnv(Map.of("CREDENCE_ENV", "staging")));
        assertThrows(IllegalArgumentException.class, () -> Config.fromEnv(Map.of("CREDENCE_ENV", "production", "CREDENCE_VAULT_KEY", "short", "CREDENCE_MPP_SECRET", "x".repeat(32))));
        Config prod = Config.fromEnv(Map.of("CREDENCE_ENV", "production", "CREDENCE_VAULT_KEY", "v".repeat(32), "CREDENCE_MPP_SECRET", "m".repeat(32)));
        assertFalse(prod.sandbox());
        assertFalse(prod.allowLoopbackWebhooks(), "production never allows loopback webhooks, whatever the env says");
        assertFalse(Config.fromEnv(Map.of("CREDENCE_ENV", "production", "CREDENCE_VAULT_KEY", "v".repeat(32), "CREDENCE_MPP_SECRET", "m".repeat(32), "CREDENCE_ALLOW_LOOPBACK_WEBHOOKS", "true")).allowLoopbackWebhooks());
    }

    @Test
    void apiKeysAreOnlyKeptAsHashesAndFirstTransactionIsReportedOnce() {
        Fixture f = new Fixture();
        Identities.Issued i = f.identities.issue(Identities.Kind.AGENT_PLATFORM, "m_sandbox", true);
        assertTrue(f.identities.authenticate(i.apiKey()).isPresent());
        assertTrue(f.identities.authenticate(i.apiKey() + "x").isEmpty());
        assertTrue(f.identities.authenticate(null).isEmpty());
        assertTrue(i.identity().requiresSignature());
        f.clock.advance(Duration.ofSeconds(42));
        assertEquals(Duration.ofSeconds(42), f.identities.markFirstTransaction(i.identity(), f.clock.instant()).orElseThrow());
        assertTrue(f.identities.markFirstTransaction(i.identity(), f.clock.instant()).isEmpty());
    }

    // ------------------------------------------------------------------ MPP

    private static Map<String, String> params(String header) {
        Map<String, String> m = new LinkedHashMap<>();
        Matcher mt = Pattern.compile("(\\w+)=\"([^\"]*)\"").matcher(header);
        while (mt.find()) m.put(mt.group(1), mt.group(2));
        return m;
    }

    private static String credential(Map<String, String> ch, String token) {
        Map<String, Object> cred = new LinkedHashMap<>();
        cred.put("challenge", new LinkedHashMap<String, Object>(ch));
        cred.put("payload", Map.of("token", token));
        return "Payment " + Signing.b64url(Json.canonical(cred).getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void mppChallengePayReceiptReplayAndTamper() {
        Fixture f = new Fixture();
        MppService mpp = new MppService(f.cfg, f.clock, f.vault, f.gateway, f.evidence, f.metrics, 25, "usd");

        MppService.Result first = mpp.handle(null, "/mpp/market-snapshot");
        assertEquals(402, first.status());
        Map<String, String> ch = params(first.headers().get("WWW-Authenticate"));
        assertEquals("charge", ch.get("intent"));
        String reqJson = new String(Signing.b64urlDecode(ch.get("request")), StandardCharsets.UTF_8);
        assertEquals("{\"amount\":25,\"currency\":\"usd\",\"recipient\":\"m_sandbox\"}", reqJson);

        // The payer binds a delegated token to THIS challenge id, then retries with a credential.
        String token = f.token(f.agent, ch.get("id"), 25, "4242424242424242");
        String cred = credential(ch, token);
        MppService.Result paid = mpp.handle(cred, "/mpp/market-snapshot");
        assertEquals(200, paid.status());
        Map<?, ?> receipt = (Map<?, ?>) Json.parse(Signing.b64urlDecode(paid.headers().get("Payment-Receipt")));
        assertEquals("success", receipt.get("status"));
        assertEquals(ch.get("id"), receipt.get("challenge_id"));
        assertEquals(1, f.psp.authorizationsCreated());

        // Replaying the same credential never pays or serves twice.
        MppService.Result replay = mpp.handle(cred, "/mpp/market-snapshot");
        assertEquals(402, replay.status());
        assertTrue(String.valueOf(replay.body().get("type")).endsWith("challenge-used"));
        assertEquals(1, f.psp.authorizationsCreated());
    }

    @Test
    void mppRejectsAlteredChallengesExpiredChallengesAndForeignTokens() {
        Fixture f = new Fixture();
        MppService mpp = new MppService(f.cfg, f.clock, f.vault, f.gateway, f.evidence, f.metrics, 25, "usd");
        Map<String, String> ch = params(mpp.handle(null, "/r").headers().get("WWW-Authenticate"));
        String token = f.token(f.agent, ch.get("id"), 25, "4242424242424242");

        // Cheaper request but the original id: the HMAC no longer matches.
        Map<String, String> cheaper = new LinkedHashMap<>(ch);
        cheaper.put("request", Signing.b64url("{\"amount\":1,\"currency\":\"usd\",\"recipient\":\"m_sandbox\"}".getBytes(StandardCharsets.UTF_8)));
        MppService.Result r1 = mpp.handle(credential(cheaper, token), "/r");
        assertEquals(402, r1.status());
        assertTrue(String.valueOf(r1.body().get("type")).endsWith("invalid-challenge"));

        // A token whose allowance names a different challenge cannot pay this one.
        String other = f.token(f.agent, "some-other-challenge", 25, "4242424242424242");
        MppService.Result r2 = mpp.handle(credential(ch, other), "/r");
        assertEquals(402, r2.status());
        assertTrue(String.valueOf(r2.body().get("detail")).contains("different checkout session"));

        // Expired challenge.
        f.clock.advance(Duration.ofMinutes(6));
        MppService.Result r3 = mpp.handle(credential(ch, token), "/r");
        assertTrue(String.valueOf(r3.body().get("type")).endsWith("challenge-expired"));

        // Garbage credentials get a fresh challenge, never a 500.
        assertEquals(402, mpp.handle("Payment !!!", "/r").status());
        assertEquals(402, mpp.handle("Payment " + Signing.b64url("[1]".getBytes(StandardCharsets.UTF_8)), "/r").status());
        assertEquals(402, mpp.handle("Bearer abc", "/r").status());
        assertEquals(0, f.psp.authorizationsCreated());
        assertNotEquals(null, f.metrics.render());
    }

    @Test
    void mppDeclinedCardFreesTheChallengeForAnotherAttempt() {
        Fixture f = new Fixture();
        MppService mpp = new MppService(f.cfg, f.clock, f.vault, f.gateway, f.evidence, f.metrics, 25, "usd");
        Map<String, String> ch = params(mpp.handle(null, "/r").headers().get("WWW-Authenticate"));
        String bad = f.token(f.agent, ch.get("id"), 25, "4000000000000002");
        MppService.Result d = mpp.handle(credential(ch, bad), "/r");
        assertEquals(402, d.status());
        assertTrue(String.valueOf(d.body().get("type")).endsWith("payment-declined"));
        String good = f.token(f.agent, ch.get("id"), 25, "4242424242424242");
        assertEquals(200, mpp.handle(credential(ch, good), "/r").status());
    }
}
