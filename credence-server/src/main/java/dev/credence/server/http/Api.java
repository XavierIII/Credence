package dev.credence.server.http;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.error.ApiError;
import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.json.JsonParseException;
import dev.credence.protocol.mandate.Jose;
import dev.credence.protocol.mandate.MerchantAuth;
import dev.credence.protocol.sign.Signing;
import dev.credence.server.domain.Catalog;
import dev.credence.server.domain.CheckoutService;
import dev.credence.server.domain.Evidence;
import dev.credence.server.domain.Identities;
import dev.credence.server.domain.Identities.Identity;
import dev.credence.server.domain.MppService;
import dev.credence.server.domain.Reporting;
import dev.credence.server.domain.Vault;
import dev.credence.server.domain.Webhooks;
import dev.credence.server.http.Router.Access;
import dev.credence.server.http.Router.Ctx;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Ids;
import dev.credence.server.platform.Log;
import dev.credence.server.platform.Metrics;
import dev.credence.server.platform.RateLimiter;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The HTTP surface, as a pure function from {@link Req} to {@link Resp} so every behaviour here is testable without a socket.
 *
 * <p>Pipeline order is deliberate: size limit, routing, authentication, rate limit, content type, request signature,
 * idempotency, handler. Cheap rejections come first; nothing that costs money or state runs before the caller is authenticated
 * and its request is proven well-formed; the idempotency claim is taken only for requests that will really execute.
 */
public final class Api {
    public record Deps(Config cfg, Clock clock, CheckoutService checkout, Vault vault, Identities identities, Evidence evidence,
                       Webhooks webhooks, MppService mpp, Metrics metrics, Log log, RateLimiter limiter, KeyPair merchantKey,
                       Function<String, Catalog> catalogs) {}

    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._-]{1,128}");
    private static final Duration SIGNATURE_TOLERANCE = Duration.ofMinutes(5);
    static final String PROBLEM_JSON = "application/problem+json";

    private final Deps d;
    private final Router router = new Router();
    private final IdempotencyStore idem = new IdempotencyStore();
    private final String merchantKid;
    private volatile boolean draining;

    public Api(Deps deps) {
        this.d = deps;
        this.merchantKid = Jose.thumbprint(deps.merchantKey().getPublic());
        routes();
    }

    public void setDraining(boolean draining) { this.draining = draining; }

    public String merchantKid() { return merchantKid; }

    // ================================================================== routes

    private void routes() {
        // ---- ACP checkout
        router.add("POST", "/checkout_sessions", Access.AGENT, true, c -> {
            Checkout.CheckoutSession s = d.checkout().create(c.identity(), Checkout.CreateRequest.fromJson(body(c)));
            return session(201, s);
        });
        router.add("GET", "/checkout_sessions/{id}", Access.ANY, false, c -> session(200, d.checkout().get(c.identity(), c.params().get("id"))));
        router.add("POST", "/checkout_sessions/{id}", Access.AGENT, false, c ->
                session(200, d.checkout().update(c.identity(), c.params().get("id"), Checkout.UpdateRequest.fromJson(body(c)))));
        router.add("POST", "/checkout_sessions/{id}/complete", Access.AGENT, true, c ->
                session(200, d.checkout().complete(c.identity(), c.params().get("id"), Checkout.CompleteRequest.fromJson(body(c)))));
        router.add("POST", "/checkout_sessions/{id}/cancel", Access.AGENT, false, c ->
                session(200, d.checkout().cancel(c.identity(), c.params().get("id"))));
        router.add("GET", "/checkout_sessions/{id}/evidence", Access.ANY, false, c -> {
            List<Evidence.Entry> entries = d.checkout().evidenceFor(c.identity(), c.params().get("id"));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("object", "list");
            out.put("data", entries.stream().map(Evidence.Entry::toJson).toList());
            return Resp.json(200, out);
        });
        router.add("POST", "/checkout_sessions/{id}/review", Access.ADMIN, true, c -> {
            String decision = body(c).reqOneOf("decision", java.util.Set.of("approve", "reject"));
            return session(200, d.checkout().review(c.identity(), c.params().get("id"), decision.equals("approve")));
        });

        // ---- ACP delegated payment
        router.add("POST", "/agentic_commerce/delegate_payment", Access.AGENT, true, c -> {
            DelegatedPayment.Response r = d.vault().store(c.identity().id(), DelegatedPayment.Request.fromJson(body(c)));
            d.metrics().inc("delegated_payments_total");
            return Resp.json(201, r.toJson());
        });

        // ---- merchant operations
        router.add("GET", "/v1/reports/transactions", Access.ADMIN, false, c -> {
            List<Evidence.Entry> chain = d.evidence().forMerchant(c.identity().merchantId());
            Map<String, Object> out = new LinkedHashMap<>(Reporting.transactions(chain));
            out.put("evidence_head", d.evidence().head(c.identity().merchantId()));
            out.put("evidence_chain_valid", Evidence.verify(chain));
            return Resp.json(200, out);
        });
        router.add("PUT", "/v1/webhook_endpoint", Access.ADMIN, false, c -> {
            JObj b = body(c);
            String secret = b.reqStr("secret", 256);
            Webhooks.Endpoint e = d.webhooks().register(c.identity().merchantId(), b.reqStr("url", 2048), secret.getBytes(StandardCharsets.UTF_8));
            return Resp.json(200, Map.of("url", e.url()));
        });
        router.add("GET", "/v1/webhook_events", Access.ADMIN, false, c -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("object", "list");
            out.put("data", d.webhooks().events(c.identity().merchantId()).stream().map(Webhooks.Event::deliveryJson).toList());
            return Resp.json(200, out);
        });
        router.add("PUT", "/v1/trusted_user_keys", Access.ADMIN, false, c -> {
            try {
                String kid = d.checkout().trustUserKey(Jose.fromJwk(body(c).reqObj("jwk").raw()));
                return Resp.json(200, Map.of("kid", kid));
            } catch (Jose.JoseException e) {
                throw ApiException.invalid(e.getMessage(), "$.jwk");
            }
        });

        // ---- discovery, machine payments, ops
        router.add("GET", "/.well-known/ucp", Access.PUBLIC, false, this::ucpProfile);
        router.add("GET", "/mpp/market-snapshot", Access.PUBLIC, false, c -> {
            MppService.Result r = d.mpp().handle(c.req().header("authorization"), c.req().path());
            Resp resp = Resp.json(r.status(), r.body());
            if (r.status() == 402) resp = new Resp(402, new LinkedHashMap<>(Map.of("Content-Type", PROBLEM_JSON)), resp.body());
            for (var h : r.headers().entrySet()) resp = resp.with(h.getKey(), h.getValue());
            return resp;
        });
        router.add("GET", "/healthz", Access.PUBLIC, false, c -> Resp.json(200, Map.of("status", "ok")));
        router.add("GET", "/readyz", Access.PUBLIC, false, c -> draining ? Resp.json(503, Map.of("status", "draining")) : Resp.json(200, Map.of("status", "ready")));
        router.add("GET", "/metrics", d.cfg().sandbox() ? Access.PUBLIC : Access.ADMIN, false, c -> Resp.text(200, "text/plain; version=0.0.4", d.metrics().render()));
        if (d.cfg().sandbox()) router.add("POST", "/v1/sandbox/onboard", Access.PUBLIC, false, this::onboard);
    }

    // ================================================================== pipeline

    public Resp handle(Req req) {
        long t0 = System.nanoTime();
        String rid = requestId(req);
        String route = "unmatched";
        String identityId = null;
        Resp resp;
        try {
            if (req.body().length > d.cfg().maxBodyBytes()) throw ApiException.payloadTooLarge(d.cfg().maxBodyBytes());
            Router.Match m = router.find(req.method(), req.path());
            if (m == null) {
                var allowed = router.allowedMethods(req.path());
                if (allowed.isEmpty()) throw ApiException.notFound("no such endpoint");
                throw ApiException.methodNotAllowed("method_not_allowed", "use " + String.join(", ", allowed)).withHeader("Allow", String.join(", ", allowed));
            }
            route = m.route().template();
            Instant now = d.clock().instant();
            Identity who = authenticate(req, m.route().access());
            if (who != null) identityId = who.id();
            rateLimit(who, req);
            checkBodyHeaders(req, who, now);
            Ctx ctx = new Ctx(req, who, m.params(), rid, now);
            resp = withIdempotency(m.route(), ctx);
        } catch (ApiException e) {
            resp = error(e);
        } catch (RuntimeException e) {
            d.log().error("unhandled", "request_id", rid, "route", route, "error", e.getClass().getName(), "message", String.valueOf(e.getMessage()));
            resp = error(ApiException.processing("an internal error occurred; quote request id " + rid));
        }
        resp = resp.with("Request-Id", rid).with("Cache-Control", "no-store").with("X-Content-Type-Options", "nosniff");
        double secs = (System.nanoTime() - t0) / 1e9;
        String cls = (resp.status() / 100) + "xx";
        d.metrics().inc("http_requests_total", "route", route, "method", req.method(), "status", cls);
        d.metrics().observe("http_request_seconds", secs, "route", route);
        d.log().info("http", "request_id", rid, "method", req.method(), "route", route, "status", (long) resp.status(),
                "ms", (long) (secs * 1000), "identity", identityId == null ? "-" : identityId);
        return resp;
    }

    private static String requestId(Req req) {
        String h = req.header("request-id");
        return h != null && REQUEST_ID.matcher(h).matches() ? h : Ids.request();
    }

    private Identity authenticate(Req req, Access access) {
        if (access == Access.PUBLIC) return null;
        String h = req.header("authorization");
        if (h == null || !h.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw ApiException.unauthorized("missing_credentials", "send your API key as 'Authorization: Bearer <key>'").withHeader("WWW-Authenticate", "Bearer realm=\"credence\"");
        }
        Identity who = d.identities().authenticate(h.substring(7).trim())
                .orElseThrow(() -> ApiException.unauthorized("invalid_credentials", "unknown API key").withHeader("WWW-Authenticate", "Bearer realm=\"credence\""));
        if (access == Access.AGENT && who.kind() != Identities.Kind.AGENT_PLATFORM || access == Access.ADMIN && who.kind() != Identities.Kind.MERCHANT_ADMIN) {
            throw ApiException.forbidden("wrong_credential_type", "this endpoint requires a " + (access == Access.AGENT ? "agent platform" : "merchant admin") + " key");
        }
        return who;
    }

    private void rateLimit(Identity who, Req req) {
        String key = who != null ? who.id() : "ip:" + req.remote();
        RateLimiter.Decision dec = d.limiter().tryAcquire(key, System.nanoTime());
        if (!dec.allowed()) {
            d.metrics().inc("rate_limited_total");
            throw ApiException.rateLimited(dec.retryAfterSeconds());
        }
    }

    private void checkBodyHeaders(Req req, Identity who, Instant now) {
        boolean writes = req.method().equals("POST") || req.method().equals("PUT");
        if (writes && req.body().length > 0) {
            String ct = req.header("content-type");
            if (ct == null || !ct.toLowerCase().startsWith("application/json")) {
                throw new ApiException(415, new ApiError(ApiError.INVALID_REQUEST, "unsupported_media_type", "Content-Type must be application/json", null));
            }
        }
        if (who != null && who.requiresSignature()) {
            String ts = req.header("timestamp");
            String sig = req.header("signature");
            Signing.Result r = ts == null || sig == null ? Signing.Result.MALFORMED_SIGNATURE
                    : Signing.verifyRequest(who.signingSecret(), ts, req.body(), sig, now, SIGNATURE_TOLERANCE);
            if (r != Signing.Result.OK) {
                d.metrics().inc("signature_failures_total", "reason", r.name().toLowerCase());
                throw ApiException.unauthorized("invalid_signature", "request signature check failed: " + r.name().toLowerCase().replace('_', ' '));
            }
        }
    }

    private Resp withIdempotency(Router.Route route, Ctx c) {
        String key = c.req().header("idempotency-key");
        boolean post = c.req().method().equals("POST");
        if (key == null) {
            if (route.idempotencyRequired() && post) {
                throw ApiException.invalid("idempotency_key_required", "send an Idempotency-Key header (a UUID is fine) on this endpoint", "$.headers.Idempotency-Key");
            }
            return route.handler().handle(c);
        }
        if (!post) return route.handler().handle(c);
        if (key.isBlank() || key.length() > 255) throw ApiException.invalid("Idempotency-Key must be 1-255 characters", "$.headers.Idempotency-Key");
        String scoped = c.identity() == null ? "anon|" + key : c.identity().id() + "|" + key;
        String fingerprint = Signing.sha256B64url(c.req().method() + " " + c.req().path() + "\n") + Signing.sha256B64url(new String(c.req().body(), StandardCharsets.ISO_8859_1));
        IdempotencyStore.Claim claim = idem.begin(scoped, fingerprint, c.now());
        switch (claim.kind()) {
            case REPLAY -> {
                d.metrics().inc("idempotent_replays_total");
                return claim.stored().with("Idempotent-Replayed", "true").with("Idempotency-Key", key);
            }
            case IN_FLIGHT -> throw ApiException.conflict("idempotency_in_flight", "a request with this Idempotency-Key is still being processed");
            case MISMATCH -> throw ApiException.unprocessable("idempotency_key_reused", "this Idempotency-Key was already used with different parameters", "$.headers.Idempotency-Key");
            default -> { }
        }
        Resp r;
        try {
            r = route.handler().handle(c);
        } catch (ApiException e) {
            r = error(e);
            idem.finish(scoped, r, d.clock().instant());
            throw e;
        } catch (RuntimeException e) {
            idem.abandon(scoped);
            throw e;
        }
        idem.finish(scoped, r, d.clock().instant());
        return r.with("Idempotency-Key", key);
    }

    // ================================================================== helpers

    private static JObj body(Ctx c) {
        if (c.req().body().length == 0) throw ApiException.invalid("request body is required", "$");
        try {
            return JObj.of(Json.parse(c.req().body()), "$");
        } catch (JsonParseException e) {
            throw ApiException.invalid("request body is not valid JSON: " + e.getMessage(), "$");
        }
    }

    static Resp error(ApiException e) {
        Resp r = Resp.json(e.status(), e.error().toJson());
        for (var h : e.headers().entrySet()) r = r.with(h.getKey(), h.getValue());
        return r;
    }

    /** Serializes a checkout and attaches the merchant's detached signature over its canonical form. */
    private Resp session(int status, Checkout.CheckoutSession s) {
        Map<String, Object> j = new LinkedHashMap<>(s.toJson());
        j.remove("ap2");
        Map<String, Object> ap2 = new LinkedHashMap<>();
        ap2.put("merchant_authorization", MerchantAuth.sign(j, d.merchantKey().getPrivate(), merchantKid));
        j.put("ap2", ap2);
        return Resp.json(status, j);
    }

    // ================================================================== discovery and onboarding

    /**
     * UCP-style business profile. The profile's overall shape is Credence's own reading of the UCP discovery model
     * (see docs/PROTOCOLS.md); what matters operationally is that it publishes the key agents use to verify
     * {@code ap2.merchant_authorization}.
     */
    private Resp ucpProfile(Ctx c) {
        String host = c.req().header("host");
        String base = (host == null ? "localhost:" + d.cfg().port() : host);
        String origin = (d.cfg().sandbox() ? "http://" : "https://") + base;
        Map<String, Object> checkoutCap = new LinkedHashMap<>();
        checkoutCap.put("name", "dev.ucp.shopping.checkout");
        checkoutCap.put("version", "credence-sandbox");
        checkoutCap.put("endpoint", origin + "/checkout_sessions");
        Map<String, Object> ap2Cap = new LinkedHashMap<>();
        ap2Cap.put("name", "dev.ucp.shopping.ap2_mandates");
        ap2Cap.put("extends", "dev.ucp.shopping.checkout");
        ap2Cap.put("version", "credence-sandbox");
        Map<String, Object> key = new LinkedHashMap<>(Jose.toJwk(d.merchantKey().getPublic()));
        key.put("kid", merchantKid);
        key.put("use", "sig");
        key.put("alg", "ES256");
        Map<String, Object> handler = new LinkedHashMap<>();
        handler.put("id", "credence");
        handler.put("delegate_payment", origin + "/agentic_commerce/delegate_payment");
        Map<String, Object> ucp = new LinkedHashMap<>();
        ucp.put("version", "credence-sandbox");
        ucp.put("capabilities", List.of(checkoutCap, ap2Cap));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ucp", ucp);
        out.put("payment_handlers", List.of(handler));
        out.put("signing_keys", List.of(key));
        return Resp.json(200, out);
    }

    /** Sandbox only: a fresh, isolated merchant tenant with an agent key and an admin key. Zero to first request with no signup. */
    private Resp onboard(Ctx c) {
        String tenant = "m_" + Signing.randomB64url(6);
        Identities.Issued agent = d.identities().issue(Identities.Kind.AGENT_PLATFORM, tenant, false);
        Identities.Issued admin = d.identities().issue(Identities.Kind.MERCHANT_ADMIN, tenant, false);
        Map<String, Object> cards = new LinkedHashMap<>();
        cards.put("4242424242424242", "approved");
        cards.put("4000000000000002", "declined: card_declined");
        cards.put("4000000000009995", "declined: insufficient_funds");
        cards.put("4000000000000069", "declined: expired_card");
        cards.put("4000000000003220", "requires 3DS authentication");
        cards.put("4000000000000341", "first attempt times out after succeeding; a retry returns the original result");
        cards.put("4000000000000259", "PSP outage: every attempt times out");
        Map<String, Object> catalog = new LinkedHashMap<>();
        d.catalogs().apply(tenant);
        for (String sku : List.of("sku_tee", "sku_socks", "sku_ebook", "sku_laptop", "sku_limited")) {
            d.catalogs().apply(tenant).find(sku).ifPresent(p -> catalog.put(p.id(), Map.of("name", p.name(), "unit_amount", p.unitAmount(), "currency", p.currency())));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("merchant_id", tenant);
        out.put("agent_api_key", agent.apiKey());
        out.put("admin_api_key", admin.apiKey());
        out.put("test_cards", cards);
        out.put("catalog", catalog);
        out.put("note", "Sandbox tenant. No real card network, issuer or PSP is contacted.");
        return Resp.json(201, out);
    }
}
