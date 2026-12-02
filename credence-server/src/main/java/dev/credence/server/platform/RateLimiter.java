package dev.credence.server.platform;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Token bucket per key. Lock-free reads, a short synchronized section per bucket. */
public final class RateLimiter {
    public record Decision(boolean allowed, long retryAfterSeconds) {}

    private static final class Bucket {
        double tokens;
        long lastNanos;
    }

    private final double capacity;
    private final double refillPerSecond;
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final int maxKeys;

    public RateLimiter(double capacity, double refillPerSecond, int maxKeys) {
        if (capacity < 1 || refillPerSecond <= 0) throw new IllegalArgumentException("capacity >= 1 and refill > 0 required");
        this.capacity = capacity;
        this.refillPerSecond = refillPerSecond;
        this.maxKeys = maxKeys;
    }

    public Decision tryAcquire(String key, long nowNanos) {
        if (buckets.size() > maxKeys) evictIdle(nowNanos);
        Bucket b = buckets.computeIfAbsent(key, k -> { Bucket nb = new Bucket(); nb.tokens = capacity; nb.lastNanos = nowNanos; return nb; });
        synchronized (b) {
            double elapsed = Math.max(0, (nowNanos - b.lastNanos) / 1e9);
            b.tokens = Math.min(capacity, b.tokens + elapsed * refillPerSecond);
            b.lastNanos = nowNanos;
            if (b.tokens >= 1) {
                b.tokens -= 1;
                return new Decision(true, 0);
            }
            return new Decision(false, (long) Math.ceil((1 - b.tokens) / refillPerSecond));
        }
    }

    /** Drops buckets that have been full (idle) for a while: bounds memory under key-flooding. */
    private void evictIdle(long nowNanos) {
        double idleNanos = capacity / refillPerSecond * 1e9;
        buckets.entrySet().removeIf(e -> nowNanos - e.getValue().lastNanos > idleNanos);
    }

    public int size() { return buckets.size(); }
}
