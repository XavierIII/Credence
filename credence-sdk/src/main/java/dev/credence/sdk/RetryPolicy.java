package dev.credence.sdk;

/** Bounded exponential backoff with full jitter. Retries are only ever sent with the original idempotency key. */
public record RetryPolicy(int maxAttempts, long baseDelayMillis, long maxDelayMillis) {
    public static RetryPolicy standard() { return new RetryPolicy(4, 200, 5_000); }

    public static RetryPolicy none() { return new RetryPolicy(1, 0, 0); }

    /** Delay before attempt {@code n} (1-based count of attempts already made), jittered into [0, cap]. */
    long delayMillis(int attemptsMade, Long retryAfterSeconds, java.util.Random rnd) {
        if (retryAfterSeconds != null) return Math.min(maxDelayMillis * 2, retryAfterSeconds * 1000L); // the server's instruction wins, within reason
        long cap = Math.min(maxDelayMillis, baseDelayMillis << Math.min(attemptsMade - 1, 20));
        return cap <= 0 ? 0 : (long) (rnd.nextDouble() * cap);
    }
}
