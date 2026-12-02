package dev.credence.sdk;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.error.ApiError;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.json.JsonParseException;
import dev.credence.protocol.mandate.Jose;
import dev.credence.protocol.mandate.MerchantAuth;
import dev.credence.protocol.sign.Signing;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;
import java.util.function.LongConsumer;

/**
 * A small, dependency-free client for the Credence API.
 *
 * <p>What it does so integrators do not have to:
 * <ul>
 *   <li>Sends an {@code Idempotency-Key} on every POST and reuses it across retries, so retrying a payment is always safe.</li>
 *   <li>Retries network failures, 429, 5xx and in-flight idempotency conflicts with jittered backoff, honouring {@code Retry-After}.</li>
 *   <li>Never retries a 4xx that retrying cannot fix; throws {@link CredenceException} with the server's code, param and request id.</li>
 *   <li>Signs requests when a signing secret is configured.</li>
 *   <li>Verifies the merchant's signature on a checkout against the key published at {@code /.well-known/ucp}.</li>
 * </ul>
 */
public final class CredenceClient {
    private final String base;
    private final String apiKey;
    private final byte[] signingSecret;
    private final RetryPolicy retry;
    private final Duration timeout;
    private final HttpClient http;
    private final Clock clock;
    private final LongConsumer sleeper;
    private final Random rnd = new Random();
    private volatile Map<String, PublicKey> merchantKeys;

    private CredenceClient(Builder b) {
        this.base = b.baseUrl.endsWith("/") ? b.baseUrl.substring(0, b.baseUrl.length() - 1) : b.baseUrl;
        this.apiKey = b.apiKey;
        this.signingSecret = b.signingSecret;
        this.retry = b.retry;
        this.timeout = b.timeout;
        this.clock = b.clock;
        this.sleeper = b.sleeper;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    public static Builder builder(String baseUrl) { return new Builder(baseUrl); }

    public static final class Builder {
        private final String baseUrl;
        private String apiKey;
        private byte[] signingSecret;
        private RetryPolicy retry = RetryPolicy.standard();
        private Duration timeout = Duration.ofSeconds(10);
        private Clock clock = Clock.systemUTC();
        private LongConsumer sleeper = ms -> {
            try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        };

        private Builder(String baseUrl) { this.baseUrl = baseUrl; }

        public Builder apiKey(String k) { this.apiKey = k; return this; }
        public Builder signingSecret(byte[] s) { this.signingSecret = s; return this; }
        public Builder retry(RetryPolicy r) { this.retry = r; return this; }
        public Builder timeout(Duration t) { this.timeout = t; return this; }
        public Builder clock(Clock c) { this.clock = c; return this; }
        /** Test hook: replaces Thread.sleep. */
        public Builder sleeper(LongConsumer s) { this.sleeper = s; return this; }
        public CredenceClient build() { return new CredenceClient(this); }
    }

    // ================================================================== checkout API

    public Checkout.CheckoutSession createCheckout(Checkout.CreateRequest r) { return session(post("/checkout_sessions", r.toJson(), null)); }

    public Checkout.CheckoutSession getCheckout(String id) { return session(send("GET", "/checkout_sessions/" + id, null, null)); }

    public Checkout.CheckoutSession updateCheckout(String id, Checkout.UpdateRequest r) { return session(post("/checkout_sessions/" + id, r.toJson(), null)); }

    public Checkout.CheckoutSession cancelCheckout(String id) { return session(post("/checkout_sessions/" + id + "/cancel", null, null)); }

    /** Completing is safe to call again with the same arguments: the server replays or returns the existing order. */
    public Checkout.CheckoutSession completeCheckout(String id, Checkout.CompleteRequest r) { return session(post("/checkout_sessions/" + id + "/complete", r.toJson(), null)); }

    public DelegatedPayment.Response delegatePayment(DelegatedPayment.Request r) {
        return DelegatedPayment.Response.fromJson(obj(post("/agentic_commerce/delegate_payment", r.toJson(), null)));
    }

    /** Evidence entries for a checkout, as the server recorded them. */
    public List<Map<String, Object>> evidence(String checkoutId) {
        Object data = obj(send("GET", "/checkout_sessions/" + checkoutId + "/evidence", null, null)).raw().get("data");
        @SuppressWarnings("unchecked") List<Map<String, Object>> l = (List<Map<String, Object>>) data;
        return l;
    }

    // ---- merchant admin
    public Map<String, Object> transactionReport() { return obj(send("GET", "/v1/reports/transactions", null, null)).raw(); }

    public Checkout.CheckoutSession review(String id, boolean approve) { return session(post("/checkout_sessions/" + id + "/review", Map.of("decision", approve ? "approve" : "reject"), null)); }

    public void registerWebhook(String url, String secret) { send("PUT", "/v1/webhook_endpoint", Map.of("url", url, "secret", secret), null); }

    public String trustUserKey(PublicKey userKey) { return String.valueOf(obj(send("PUT", "/v1/trusted_user_keys", Map.of("jwk", Jose.toJwk(userKey)), null)).raw().get("kid")); }

    // ================================================================== discovery and verification

    /** Loads (and caches) the merchant's published signing keys. */
    public synchronized Map<String, PublicKey> merchantKeys() {
        if (merchantKeys == null) {
            Map<String, PublicKey> m = new HashMap<>();
            JObj profile = obj(sendUnauthenticated("GET", "/.well-known/ucp"));
            for (JObj k : profile.optObjList("signing_keys", 10)) {
                try { m.put(k.reqStr("kid", 128), Jose.fromJwk(k.raw())); } catch (Jose.JoseException e) { /* skip unusable keys */ }
            }
            merchantKeys = Map.copyOf(m);
        }
        return merchantKeys;
    }

    /**
     * Checks the merchant's detached signature over this checkout. Do this before asking a user to sign a mandate: it proves the prices
     * in front of you are the ones the merchant quoted, not ones altered in transit or by an intermediary.
     */
    public MerchantAuth.Result verifyMerchantAuthorization(Checkout.CheckoutSession s) {
        Object ap2 = s.ap2() == null ? null : s.ap2().get("merchant_authorization");
        if (!(ap2 instanceof String jws)) return MerchantAuth.Result.MALFORMED;
        Map<String, Object> j = new LinkedHashMap<>(s.toJson());
        j.remove("ap2");
        Map<String, PublicKey> keys = merchantKeys();
        return MerchantAuth.verify(j, jws, keys::get);
    }

    // ================================================================== transport

    private record Raw(int status, Map<String, String> headers, byte[] body) {}

    private Raw post(String path, Object body, String idempotencyKey) {
        return send("POST", path, body, idempotencyKey == null ? UUID.randomUUID().toString() : idempotencyKey);
    }

    private Raw sendUnauthenticated(String method, String path) { return attempt(method, path, null, null, false); }

    private Raw send(String method, String path, Object body, String idempotencyKey) {
        byte[] bytes = body == null ? null : Json.write(body).getBytes(StandardCharsets.UTF_8);
        CredenceException last = null;
        for (int attempt = 1; attempt <= retry.maxAttempts(); attempt++) {
            try {
                Raw r = attempt(method, path, bytes, idempotencyKey, true);
                if (r.status() < 400) return r;
                last = toException(r);
            } catch (CredenceException e) {
                last = e;
            }
            boolean retryable = last.retryable() && (method.equals("GET") || idempotencyKey != null || method.equals("PUT"));
            if (!retryable || attempt == retry.maxAttempts()) throw last;
            sleeper.accept(retry.delayMillis(attempt, last.retryAfterSeconds(), rnd));
        }
        throw last;
    }

    private Raw attempt(String method, String path, byte[] body, String idempotencyKey, boolean auth) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path)).timeout(timeout);
        b.header("Accept", "application/json");
        b.header("User-Agent", "credence-java-sdk/0.1");
        if (auth && apiKey != null) b.header("Authorization", "Bearer " + apiKey);
        if (idempotencyKey != null) b.header("Idempotency-Key", idempotencyKey);
        if (body != null) b.header("Content-Type", "application/json");
        if (auth && signingSecret != null) {
            String ts = clock.instant().toString();
            b.header("Timestamp", ts);
            b.header("Signature", Signing.signRequest(signingSecret, ts, body == null ? new byte[0] : body));
        }
        HttpRequest.BodyPublisher pub = body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body);
        b.method(method, pub);
        try {
            HttpResponse<byte[]> r = http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
            Map<String, String> h = new HashMap<>();
            r.headers().map().forEach((k, v) -> { if (!v.isEmpty()) h.put(k.toLowerCase(), v.get(0)); });
            return new Raw(r.statusCode(), h, r.body());
        } catch (IOException e) {
            throw new CredenceException(0, "network_error", "network_error", "could not reach " + base + ": " + e.getClass().getSimpleName(), null, null, null, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CredenceException(0, "network_error", "interrupted", "interrupted", null, null, null, e);
        }
    }

    private static CredenceException toException(Raw r) {
        String rid = r.headers().get("request-id");
        Long retryAfter = null;
        try { if (r.headers().get("retry-after") != null) retryAfter = Long.parseLong(r.headers().get("retry-after")); } catch (NumberFormatException ignored) { }
        try {
            Object parsed = Json.parse(r.body());
            if (parsed instanceof Map<?, ?>) {
                ApiError e = ApiError.fromJson((Map<?, ?>) parsed);
                return new CredenceException(r.status(), e.type(), e.code(), e.message(), e.param(), rid, retryAfter, null);
            }
        } catch (RuntimeException ignored) { /* fall through to a generic error */ }
        return new CredenceException(r.status(), "unknown_error", "http_" + r.status(), "unexpected HTTP " + r.status() + " response", null, rid, retryAfter, null);
    }

    private static JObj obj(Raw r) {
        try {
            return JObj.of(Json.parse(r.body()), "$");
        } catch (RuntimeException e) {
            throw new CredenceException(r.status(), "unknown_error", "bad_response", "the server returned a body that is not a JSON object", null, r.headers().get("request-id"), null, e);
        }
    }

    private static Checkout.CheckoutSession session(Raw r) {
        try {
            return Checkout.CheckoutSession.fromJson(obj(r));
        } catch (CredenceException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new CredenceException(r.status(), "unknown_error", "bad_response", "the server returned a checkout this SDK cannot parse: " + e.getMessage(), null, r.headers().get("request-id"), null, e);
        }
    }
}
