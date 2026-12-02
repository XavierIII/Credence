package dev.credence.server.domain;

import dev.credence.protocol.json.Json;
import dev.credence.protocol.sign.Signing;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Append-only, hash-chained transaction evidence, one chain per merchant. Each entry commits to its predecessor, so removing, reordering or
 * editing any record after the fact is detectable by {@link #verifyChain()}.
 *
 * <p>This proves integrity of the log, not authenticity of its writer; a production deployment would also anchor the
 * head hash externally (signed checkpoints or a WORM store). Entries never carry tokens, card data or raw mandates, only
 * hashes and decisions.
 */
public final class Evidence {
    public record Entry(long seq, Instant at, String merchantId, String sessionId, String type, Map<String, Object> data,
                        String prevHash, String hash) {
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>(body(seq, at, merchantId, sessionId, type, data));
            m.put("prev_hash", prevHash);
            m.put("hash", hash);
            return m;
        }
    }

    private static final String GENESIS = "0".repeat(64);
    private final Map<String, List<Entry>> logs = new java.util.HashMap<>(); // one chain per merchant: exports verify standalone and never expose other tenants
    private final Clock clock;

    public Evidence(Clock clock) { this.clock = clock; }

    private static Map<String, Object> body(long seq, Instant at, String merchant, String session, String type, Map<String, Object> data) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("seq", seq);
        m.put("at", at.toString());
        m.put("merchant_id", merchant);
        m.put("session_id", session);
        m.put("type", type);
        m.put("data", data);
        return m;
    }

    private static String hash(String prev, Map<String, Object> body) { return Signing.sha256Hex(prev + "\n" + Json.canonical(body)); }

    public synchronized Entry append(String merchantId, String sessionId, String type, Map<String, Object> data) {
        List<Entry> log = logs.computeIfAbsent(merchantId, k -> new ArrayList<>());
        String prev = log.isEmpty() ? GENESIS : log.get(log.size() - 1).hash();
        long seq = log.size() + 1L;
        Instant at = clock.instant();
        Map<String, Object> copy = new LinkedHashMap<>(data);
        Entry e = new Entry(seq, at, merchantId, sessionId, type, copy, prev, hash(prev, body(seq, at, merchantId, sessionId, type, copy)));
        log.add(e);
        return e;
    }

    public synchronized List<Entry> forSession(String merchantId, String sessionId) {
        return logs.getOrDefault(merchantId, List.of()).stream().filter(e -> e.sessionId().equals(sessionId)).toList();
    }

    /** The merchant's whole chain, in order: the unit an auditor verifies. */
    public synchronized List<Entry> forMerchant(String merchantId) { return List.copyOf(logs.getOrDefault(merchantId, List.of())); }

    public synchronized boolean verifyChain(String merchantId) { return verify(logs.getOrDefault(merchantId, List.of())); }

    /** Verifies an exported chain: what an auditor would run on evidence handed over by the merchant. */
    public static boolean verify(List<Entry> entries) {
        String prev = GENESIS;
        long seq = 1;
        for (Entry e : entries) {
            if (e.seq() != seq++ || !e.prevHash().equals(prev)) return false;
            if (!e.hash().equals(hash(prev, body(e.seq(), e.at(), e.merchantId(), e.sessionId(), e.type(), e.data())))) return false;
            prev = e.hash();
        }
        return true;
    }

    /** Head hash of a merchant's chain: the value to anchor externally. */
    public synchronized String head(String merchantId) {
        List<Entry> log = logs.getOrDefault(merchantId, List.of());
        return log.isEmpty() ? GENESIS : log.get(log.size() - 1).hash();
    }
}
