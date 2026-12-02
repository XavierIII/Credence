package dev.credence.server;

import dev.credence.protocol.mandate.Jose;
import dev.credence.server.domain.Catalog;
import dev.credence.server.domain.CheckoutService;
import dev.credence.server.domain.Evidence;
import dev.credence.server.domain.Gateway;
import dev.credence.server.domain.Identities;
import dev.credence.server.domain.MppService;
import dev.credence.server.domain.ResilientGateway;
import dev.credence.server.domain.RiskEngine;
import dev.credence.server.domain.SandboxGateway;
import dev.credence.server.domain.SpendLedger;
import dev.credence.server.domain.Vault;
import dev.credence.server.domain.Webhooks;
import dev.credence.server.http.Api;
import dev.credence.server.http.HttpAdapter;
import dev.credence.server.platform.CircuitBreaker;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Log;
import dev.credence.server.platform.Metrics;
import dev.credence.server.platform.RateLimiter;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Composition root: the only place that knows which concrete adapter backs which port. */
public final class App implements AutoCloseable {
    public final Config cfg;
    public final Api api;
    public final Metrics metrics;
    public final Log log;
    public final SandboxGateway psp;
    public final Identities identities;
    public final Evidence evidence;
    public final Webhooks webhooks;
    private HttpAdapter http;
    private final ScheduledExecutorService dispatcher = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "webhook-dispatcher"); t.setDaemon(true); return t; });
    private final Clock clock;

    public App(Config cfg, Clock clock, Log log) {
        this.cfg = cfg;
        this.clock = clock;
        this.log = log;
        this.metrics = new Metrics()
                .describe("http_requests_total", "HTTP requests by route template, method and status class.")
                .describe("http_request_seconds", "HTTP request latency.")
                .describe("gateway_calls_total", "Calls to the payment provider by operation and outcome.")
                .describe("checkout_completed_total", "Checkout completion attempts by result.")
                .describe("orphan_authorizations_total", "Authorizations that could not be voided; must be zero, page on any increase.")
                .describe("time_to_first_transaction_seconds", "Seconds from API key issuance to first completed order.");
        this.psp = new SandboxGateway();
        Gateway gateway = new ResilientGateway(psp, new CircuitBreaker(5, Duration.ofSeconds(30), clock), metrics, Duration.ofSeconds(5), 2);
        this.identities = new Identities(clock);
        this.evidence = new Evidence(clock);
        this.webhooks = new Webhooks(clock, Webhooks.httpTransport(cfg.allowLoopbackWebhooks()), metrics, log, cfg.allowLoopbackWebhooks());
        Vault vault = new Vault(cfg.vaultKey(), clock);
        Map<String, Catalog> catalogs = new ConcurrentHashMap<>();
        CheckoutService checkout = new CheckoutService(cfg, clock, m -> catalogs.computeIfAbsent(m, k -> Catalog.sandbox()), vault, gateway,
                new RiskEngine(cfg.reviewThresholdMinor(), cfg.hardLimitMinor()), evidence, new SpendLedger(), webhooks, identities, metrics, log);
        MppService mpp = new MppService(cfg, clock, vault, gateway, evidence, metrics, 25, "usd");
        this.api = new Api(new Api.Deps(cfg, clock, checkout, vault, identities, evidence, webhooks, mpp, metrics, log,
                new RateLimiter(cfg.rateLimitBurst(), cfg.rateLimitPerSecond(), 100_000), Jose.generateKeyPair(), m -> catalogs.computeIfAbsent(m, k -> Catalog.sandbox())));
        metrics.gauge("up", () -> 1);
    }

    /** Starts listening. {@code port} 0 picks a free port; read it back from {@link #port()}. */
    public App start(int port, boolean loopbackOnly) throws IOException {
        http = new HttpAdapter(api, port, cfg.maxBodyBytes(), loopbackOnly);
        http.start();
        dispatcher.scheduleWithFixedDelay(() -> {
            try { webhooks.dispatchDue(clock.instant()); } catch (RuntimeException e) { log.error("dispatcher_failed", "error", e.getClass().getSimpleName()); }
        }, 1, 1, TimeUnit.SECONDS);
        log.info("started", "port", (long) http.port(), "environment", cfg.environment());
        return this;
    }

    public int port() { return http.port(); }

    @Override
    public void close() {
        dispatcher.shutdownNow();
        if (http != null) http.stop(2);
    }

    public static void main(String[] args) throws Exception {
        Config cfg = Config.fromEnv(System.getenv());
        Log log = Log.stdout(Clock.systemUTC());
        App app = new App(cfg, Clock.systemUTC(), log).start(cfg.port(), false);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            log.info("shutting_down");
            app.close();
        }));
        Thread.currentThread().join();
    }
}
