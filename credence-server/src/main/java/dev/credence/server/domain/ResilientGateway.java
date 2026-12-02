package dev.credence.server.domain;

import dev.credence.protocol.error.ApiException;
import dev.credence.server.platform.CircuitBreaker;
import dev.credence.server.platform.Metrics;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;

/**
 * Decorator adding the failure handling a payment call needs: a hard timeout, a circuit breaker, and bounded
 * retries that are safe only because every retry reuses the original idempotency key.
 *
 * <p>An open breaker means "we did not call the PSP" so it surfaces as a 503 with Retry-After; an UNKNOWN result
 * after the retry budget is returned as UNKNOWN for the caller to park (never to guess).
 */
public final class ResilientGateway implements Gateway {
    private final Gateway delegate;
    private final CircuitBreaker breaker;
    private final Metrics metrics;
    private final Duration timeout;
    private final int maxAttempts;
    private final ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor();

    public ResilientGateway(Gateway delegate, CircuitBreaker breaker, Metrics metrics, Duration timeout, int maxAttempts) {
        this.delegate = delegate;
        this.breaker = breaker;
        this.metrics = metrics;
        this.timeout = timeout;
        this.maxAttempts = maxAttempts;
    }

    @Override
    public Result authorize(AuthRequest r) { return call("authorize", () -> delegate.authorize(r)); }

    @Override
    public Result capture(String ref, long amount, String key) { return call("capture", () -> delegate.capture(ref, amount, key)); }

    @Override
    public Result voidAuthorization(String ref, String key) { return call("void", () -> delegate.voidAuthorization(ref, key)); }

    private Result call(String op, Supplier<Result> body) {
        Result last = Result.unknown("no attempt made");
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            if (!breaker.allow()) {
                metrics.inc("gateway_calls_total", "op", op, "outcome", "circuit_open");
                throw ApiException.unavailable("payment provider is temporarily unavailable", 5);
            }
            long t0 = System.nanoTime();
            last = attemptOnce(body);
            metrics.observe("gateway_call_seconds", (System.nanoTime() - t0) / 1e9, "op", op);
            metrics.inc("gateway_calls_total", "op", op, "outcome", last.outcome().name().toLowerCase());
            if (last.outcome() == Outcome.UNKNOWN) { breaker.failure(); continue; }
            breaker.success();
            return last;
        }
        return last;
    }

    private Result attemptOnce(Supplier<Result> body) {
        Future<Result> f = exec.submit(body::get);
        try {
            return f.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            f.cancel(true);
            return Result.unknown("gateway timeout");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Result.unknown("interrupted");
        } catch (java.util.concurrent.ExecutionException e) {
            return Result.unknown("gateway error: " + e.getCause().getClass().getSimpleName());
        }
    }
}
