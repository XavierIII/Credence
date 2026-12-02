package dev.credence.protocol.json;

import dev.credence.protocol.error.ApiException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A validating view over a parsed JSON object. Every accessor checks type, presence and bounds and,
 * on failure, throws an {@link ApiException} whose {@code param} is the RFC 9535 JSONPath of the
 * field (for example {@code $.items[0].quantity}). Agents get a precise, machine-readable pointer to
 * what to fix rather than a generic "bad request".
 *
 * <p>Unknown fields are ignored on purpose: protocols in this space are young and additive, and
 * rejecting unknown fields would break forward compatibility.
 */
public final class JObj {
    private final Map<String, Object> map;
    private final String path;

    private JObj(Map<String, Object> map, String path) {
        this.map = map;
        this.path = path;
    }

    public static JObj parse(String body) {
        Object v;
        try {
            v = Json.parse(body);
        } catch (JsonParseException e) {
            throw ApiException.invalid("request body is not valid JSON: " + e.getMessage(), "$");
        }
        return of(v, "$");
    }

    public static JObj of(Object v, String path) {
        if (v instanceof Map<?, ?> m) {
            @SuppressWarnings("unchecked")
            Map<String, Object> typed = (Map<String, Object>) m;
            return new JObj(typed, path);
        }
        throw ApiException.invalid("must be an object", path);
    }

    public String path() {
        return path;
    }

    public String pathOf(String key) {
        return path + "." + key;
    }

    public boolean has(String key) {
        return map.get(key) != null;
    }

    public Map<String, Object> raw() {
        return Collections.unmodifiableMap(map);
    }

    private ApiException missing(String key) {
        return ApiException.invalid("is required", pathOf(key));
    }

    // ------------------------------------------------------------------ strings

    public String reqStr(String key, int maxLen) {
        Object v = map.get(key);
        if (v == null) throw missing(key);
        return str(key, v, maxLen);
    }

    public String optStr(String key, int maxLen) {
        Object v = map.get(key);
        return v == null ? null : str(key, v, maxLen);
    }

    private String str(String key, Object v, int maxLen) {
        if (!(v instanceof String s)) throw ApiException.invalid("must be a string", pathOf(key));
        if (s.isEmpty()) throw ApiException.invalid("must not be empty", pathOf(key));
        if (s.length() > maxLen) throw ApiException.invalid("must be at most " + maxLen + " characters", pathOf(key));
        return s;
    }

    public String reqOneOf(String key, Set<String> allowed) {
        String s = reqStr(key, 64);
        if (!allowed.contains(s)) throw ApiException.invalid("must be one of " + allowed, pathOf(key));
        return s;
    }

    public String optOneOf(String key, Set<String> allowed) {
        String s = optStr(key, 64);
        if (s != null && !allowed.contains(s)) throw ApiException.invalid("must be one of " + allowed, pathOf(key));
        return s;
    }

    // ------------------------------------------------------------------ numbers and booleans

    public long reqLong(String key, long min, long max) {
        Object v = map.get(key);
        if (v == null) throw missing(key);
        return lng(key, v, min, max);
    }

    public Long optLong(String key, long min, long max) {
        Object v = map.get(key);
        return v == null ? null : lng(key, v, min, max);
    }

    private long lng(String key, Object v, long min, long max) {
        // Fractions parse to BigDecimal, so "0.30" for an amount is rejected here instead of being silently truncated.
        if (!(v instanceof Long l)) throw ApiException.invalid("must be an integer", pathOf(key));
        if (l < min || l > max) throw ApiException.invalid("must be between " + min + " and " + max, pathOf(key));
        return l;
    }

    public boolean reqBool(String key) {
        Object v = map.get(key);
        if (v == null) throw missing(key);
        if (!(v instanceof Boolean b)) throw ApiException.invalid("must be a boolean", pathOf(key));
        return b;
    }

    public Boolean optBool(String key) {
        Object v = map.get(key);
        if (v == null) return null;
        if (!(v instanceof Boolean b)) throw ApiException.invalid("must be a boolean", pathOf(key));
        return b;
    }

    // ------------------------------------------------------------------ time

    public Instant reqTime(String key) {
        return time(key, reqStr(key, 64));
    }

    public Instant optTime(String key) {
        String s = optStr(key, 64);
        return s == null ? null : time(key, s);
    }

    private Instant time(String key, String s) {
        try {
            return OffsetDateTime.parse(s).toInstant();
        } catch (DateTimeParseException e) {
            throw ApiException.invalid("must be an RFC 3339 timestamp", pathOf(key));
        }
    }

    // ------------------------------------------------------------------ nested

    public JObj reqObj(String key) {
        Object v = map.get(key);
        if (v == null) throw missing(key);
        return JObj.of(v, pathOf(key));
    }

    public JObj optObj(String key) {
        Object v = map.get(key);
        return v == null ? null : JObj.of(v, pathOf(key));
    }

    public List<JObj> reqObjList(String key, int minSize, int maxSize) {
        Object v = map.get(key);
        if (v == null) throw missing(key);
        return objList(key, v, minSize, maxSize);
    }

    public List<JObj> optObjList(String key, int maxSize) {
        Object v = map.get(key);
        return v == null ? List.of() : objList(key, v, 0, maxSize);
    }

    private List<JObj> objList(String key, Object v, int minSize, int maxSize) {
        if (!(v instanceof List<?> l)) throw ApiException.invalid("must be an array", pathOf(key));
        if (l.size() < minSize) throw ApiException.invalid("must contain at least " + minSize + " item(s)", pathOf(key));
        if (l.size() > maxSize) throw ApiException.invalid("must contain at most " + maxSize + " items", pathOf(key));
        List<JObj> out = new ArrayList<>(l.size());
        for (int i = 0; i < l.size(); i++) out.add(JObj.of(l.get(i), pathOf(key) + "[" + i + "]"));
        return out;
    }

    public List<String> optStrList(String key, int maxItems, int maxLen) {
        Object v = map.get(key);
        if (v == null) return List.of();
        if (!(v instanceof List<?> l)) throw ApiException.invalid("must be an array", pathOf(key));
        if (l.size() > maxItems) throw ApiException.invalid("must contain at most " + maxItems + " items", pathOf(key));
        List<String> out = new ArrayList<>(l.size());
        for (int i = 0; i < l.size(); i++) {
            if (!(l.get(i) instanceof String s) || s.isEmpty() || s.length() > maxLen) {
                throw ApiException.invalid("must be a non-empty string of at most " + maxLen + " characters", pathOf(key) + "[" + i + "]");
            }
            out.add(s);
        }
        return out;
    }

    /** Free-form metadata: bounded so it cannot be used to smuggle megabytes into logs or storage. */
    public Map<String, Object> optMetadata(String key, int maxEntries) {
        Object v = map.get(key);
        if (v == null) return Map.of();
        JObj o = JObj.of(v, pathOf(key));
        if (o.map.size() > maxEntries) throw ApiException.invalid("must contain at most " + maxEntries + " entries", pathOf(key));
        for (Map.Entry<String, Object> e : o.map.entrySet()) {
            if (e.getKey().length() > 64) throw ApiException.invalid("keys must be at most 64 characters", pathOf(key));
            Object val = e.getValue();
            boolean scalar = val == null || val instanceof String || val instanceof Long || val instanceof Boolean;
            if (!scalar || (val instanceof String s && s.length() > 512)) {
                throw ApiException.invalid("values must be strings (<=512 chars), integers, booleans or null", o.pathOf(e.getKey()));
            }
        }
        return Collections.unmodifiableMap(o.map);
    }
}
