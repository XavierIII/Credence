package dev.credence.sdk;

import dev.credence.protocol.json.JObj;
import dev.credence.protocol.json.Json;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

/** Sandbox bootstrap: one unauthenticated call yields an isolated merchant tenant with working keys. */
public final class Sandbox {
    private Sandbox() {}

    public record Onboarding(String merchantId, String agentApiKey, String adminApiKey, Map<String, Object> testCards) {}

    public static Onboarding onboard(String baseUrl) {
        try {
            HttpResponse<byte[]> r = HttpClient.newHttpClient().send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/v1/sandbox/onboard")).POST(HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            if (r.statusCode() != 201) {
                throw new CredenceException(r.statusCode(), "sandbox_error", "onboarding_failed", "sandbox onboarding returned HTTP " + r.statusCode(), null, null, null, null);
            }
            JObj o = JObj.of(Json.parse(r.body()), "$");
            return new Onboarding(o.reqStr("merchant_id", 64), o.reqStr("agent_api_key", 256), o.reqStr("admin_api_key", 256), o.reqObj("test_cards").raw());
        } catch (IOException e) {
            throw new CredenceException(0, "network_error", "network_error", "could not reach the sandbox at " + baseUrl, null, null, null, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CredenceException(0, "network_error", "interrupted", "interrupted", null, null, null, e);
        }
    }
}
