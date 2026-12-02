package dev.credence.server.domain;

import java.util.HashMap;
import java.util.Map;

/**
 * Replay and budget state for mandates. Keyed by session so a retry of the <em>same</em> checkout (for example after a
 * gateway timeout) is idempotent, while the same signed mandate presented to a <em>different</em> checkout is a replay.
 */
public final class SpendLedger {
    private final Map<String, String> nonceOwner = new HashMap<>();
    private final Map<String, Map<String, Long>> reservations = new HashMap<>(); // open mandate id -> session -> amount

    /** True if the nonce is new or already belongs to this session. */
    public synchronized boolean claimNonce(String nonceKey, String sessionId) {
        String owner = nonceOwner.putIfAbsent(nonceKey, sessionId);
        return owner == null || owner.equals(sessionId);
    }

    /** Reserves {@code amount} of the cumulative budget for this session; idempotent per session. */
    public synchronized boolean reserve(String openId, String sessionId, long amount, long budgetMax) {
        Map<String, Long> m = reservations.computeIfAbsent(openId, k -> new HashMap<>());
        long others = m.entrySet().stream().filter(e -> !e.getKey().equals(sessionId)).mapToLong(Map.Entry::getValue).sum();
        if (others + amount > budgetMax) return false;
        m.put(sessionId, amount);
        return true;
    }

    public synchronized void release(String openId, String sessionId) {
        Map<String, Long> m = reservations.get(openId);
        if (m != null) m.remove(sessionId);
    }

    public synchronized long reserved(String openId) {
        return reservations.getOrDefault(openId, Map.of()).values().stream().mapToLong(Long::longValue).sum();
    }
}
