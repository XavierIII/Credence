package dev.credence.server.http;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Idempotency-Key handling in the style payment APIs converged on:
 * same key + same request replays the stored response; same key + different request is a 422; same key while the first
 * is still running is a 409. Responses are stored for 24 hours, except 5xx and 429, which are deliberately <em>not</em>
 * cached so a retry re-executes (the domain layer is itself idempotent where it matters).
 */
final class IdempotencyStore {
    enum Kind { CLAIMED, REPLAY, IN_FLIGHT, MISMATCH }

    record Claim(Kind kind, Resp stored) {}

    private record Entry(String fingerprint, Resp response, Instant expires) {}

    private static final Duration TTL = Duration.ofHours(24);
    private final Map<String, Entry> entries = new HashMap<>();

    synchronized Claim begin(String key, String fingerprint, Instant now) {
        if (entries.size() > 100_000) entries.values().removeIf(e -> e.expires().isBefore(now));
        Entry e = entries.get(key);
        if (e != null && e.expires().isBefore(now)) { entries.remove(key); e = null; }
        if (e == null) {
            entries.put(key, new Entry(fingerprint, null, now.plus(TTL)));
            return new Claim(Kind.CLAIMED, null);
        }
        if (!e.fingerprint().equals(fingerprint)) return new Claim(Kind.MISMATCH, null);
        return e.response() == null ? new Claim(Kind.IN_FLIGHT, null) : new Claim(Kind.REPLAY, e.response());
    }

    synchronized void finish(String key, Resp resp, Instant now) {
        Entry e = entries.get(key);
        if (e == null) return;
        boolean cacheable = resp.status() < 500 && resp.status() != 429;
        if (cacheable) entries.put(key, new Entry(e.fingerprint(), resp, now.plus(TTL)));
        else entries.remove(key);
    }

    synchronized void abandon(String key) { entries.remove(key); }
}
