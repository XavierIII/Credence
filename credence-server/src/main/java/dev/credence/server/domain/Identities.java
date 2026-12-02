package dev.credence.server.domain;

import dev.credence.protocol.sign.Signing;
import dev.credence.server.platform.Ids;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * API identities. Keys are shown once at issuance; only their SHA-256 is kept, so a memory dump or a log of the
 * lookup table does not yield usable credentials. An identity may additionally carry a request-signing secret, which
 * makes signed requests mandatory for it.
 */
public final class Identities {
    public enum Kind { AGENT_PLATFORM, MERCHANT_ADMIN }

    public record Identity(String id, Kind kind, String merchantId, byte[] signingSecret, Instant createdAt) {
        public boolean requiresSignature() { return signingSecret != null; }
    }

    public record Issued(Identity identity, String apiKey) {}

    private final Clock clock;
    private final Map<String, Identity> byKeyHash = new ConcurrentHashMap<>();
    private final Map<String, Instant> firstTransaction = new ConcurrentHashMap<>();

    public Identities(Clock clock) { this.clock = clock; }

    public Issued issue(Kind kind, String merchantId, boolean requireSignature) {
        String key = Ids.apiKey("test", kind == Kind.AGENT_PLATFORM ? "agent" : "admin");
        byte[] secret = requireSignature ? Signing.randomB64url(32).getBytes(java.nio.charset.StandardCharsets.UTF_8) : null;
        Identity id = new Identity("idn_" + Signing.randomB64url(8), kind, merchantId, secret, clock.instant());
        byKeyHash.put(Signing.sha256Hex(key), id);
        return new Issued(id, key);
    }

    public Optional<Identity> authenticate(String apiKey) {
        return apiKey == null ? Optional.empty() : Optional.ofNullable(byKeyHash.get(Signing.sha256Hex(apiKey)));
    }

    /** Returns the time from key issuance to first completed transaction the first time only: the integration KPI. */
    public Optional<Duration> markFirstTransaction(Identity id, Instant now) {
        return firstTransaction.putIfAbsent(id.id(), now) == null ? Optional.of(Duration.between(id.createdAt(), now)) : Optional.empty();
    }
}
