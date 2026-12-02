package dev.credence.server.http;

import java.util.Map;

/** A transport-independent request. Header names are lower-cased. */
public record Req(String method, String path, Map<String, String> headers, byte[] body, String remote) {
    public String header(String name) { return headers.get(name.toLowerCase()); }

    public static Req of(String method, String path, Map<String, String> headers, byte[] body) {
        Map<String, String> h = new java.util.HashMap<>();
        headers.forEach((k, v) -> h.put(k.toLowerCase(), v));
        return new Req(method, path, h, body == null ? new byte[0] : body, "test");
    }
}
