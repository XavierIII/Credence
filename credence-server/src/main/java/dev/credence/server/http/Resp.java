package dev.credence.server.http;

import dev.credence.protocol.json.Json;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

public record Resp(int status, Map<String, String> headers, byte[] body) {
    public static Resp json(int status, Object value) {
        return new Resp(status, new LinkedHashMap<>(Map.of("Content-Type", "application/json")), Json.write(value).getBytes(StandardCharsets.UTF_8));
    }

    public static Resp text(int status, String contentType, String text) {
        return new Resp(status, new LinkedHashMap<>(Map.of("Content-Type", contentType)), text.getBytes(StandardCharsets.UTF_8));
    }

    public Resp with(String name, String value) {
        Map<String, String> h = new LinkedHashMap<>(headers);
        h.put(name, value);
        return new Resp(status, h, body);
    }

    public String bodyText() { return new String(body, StandardCharsets.UTF_8); }
}
