package dev.credence.server.http;

import dev.credence.server.domain.Identities.Identity;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Method + path-template routing with {param} segments. Route names (the templates) are the metrics labels: bounded cardinality. */
final class Router {
    enum Access { PUBLIC, AGENT, ADMIN, ANY }

    record Ctx(Req req, Identity identity, Map<String, String> params, String requestId, Instant now) {}

    @FunctionalInterface
    interface Handler { Resp handle(Ctx ctx); }

    record Route(String method, String template, String[] segments, Access access, boolean idempotencyRequired, Handler handler) {}

    record Match(Route route, Map<String, String> params) {}

    private final List<Route> routes = new ArrayList<>();

    void add(String method, String template, Access access, boolean idempotencyRequired, Handler h) {
        routes.add(new Route(method, template, template.substring(1).split("/", -1), access, idempotencyRequired, h));
    }

    Match find(String method, String path) {
        String[] segs = path.length() <= 1 ? new String[] {""} : path.substring(1).split("/", -1);
        for (Route r : routes) {
            if (!r.method().equals(method)) continue;
            Map<String, String> params = match(r.segments(), segs);
            if (params != null) return new Match(r, params);
        }
        return null;
    }

    Set<String> allowedMethods(String path) {
        String[] segs = path.length() <= 1 ? new String[] {""} : path.substring(1).split("/", -1);
        Set<String> out = new LinkedHashSet<>();
        for (Route r : routes) if (match(r.segments(), segs) != null) out.add(r.method());
        return out;
    }

    private static Map<String, String> match(String[] pattern, String[] actual) {
        if (pattern.length != actual.length) return null;
        Map<String, String> params = new HashMap<>();
        for (int i = 0; i < pattern.length; i++) {
            String p = pattern[i];
            if (p.startsWith("{") && p.endsWith("}")) {
                if (actual[i].isEmpty() || actual[i].length() > 256) return null;
                params.put(p.substring(1, p.length() - 1), actual[i]);
            } else if (!p.equals(actual[i])) {
                return null;
            }
        }
        return params;
    }
}
