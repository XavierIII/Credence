package dev.credence.sdk;

import dev.credence.protocol.json.JObj;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.sign.Signing;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;

/**
 * Verifies a webhook before you trust it. Pass the <em>raw</em> request body bytes: re-serializing parsed JSON changes the bytes
 * and breaks the signature. Delivery is at-least-once, so also dedupe on {@link Event#id()}.
 */
public final class WebhookVerifier {
    private WebhookVerifier() {}

    public record Event(String id, String type, String createdAt, Map<String, Object> data) {}

    public static final class SignatureException extends RuntimeException {
        public SignatureException(String message) { super(message); }
    }

    public static Event verify(byte[] secret, String signatureHeader, byte[] rawBody, Clock clock, Duration tolerance) {
        Signing.Result r = Signing.verifyWebhook(secret, signatureHeader, rawBody, clock.instant(), tolerance);
        if (r != Signing.Result.OK) throw new SignatureException("webhook rejected: " + r.name().toLowerCase().replace('_', ' '));
        JObj o = JObj.of(Json.parse(rawBody), "$");
        return new Event(o.reqStr("id", 128), o.reqStr("type", 64), o.reqStr("created_at", 64), o.reqObj("data").raw());
    }
}
