package dev.credence.protocol.error;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The error body every endpoint returns: {@code type}, {@code code}, {@code message}, and an
 * optional {@code param} holding the JSONPath of the offending field.
 *
 * <p>Agents branch on {@code type} and {@code code}, never on {@code message}, so those two are a
 * closed, documented vocabulary (see docs/PROTOCOLS.md). {@code message} is for humans and may change.
 */
public record ApiError(String type, String code, String message, String param) {

    // Types defined by the ACP delegated-payment spec.
    public static final String INVALID_REQUEST = "invalid_request";
    public static final String RATE_LIMIT_EXCEEDED = "rate_limit_exceeded";
    public static final String PROCESSING_ERROR = "processing_error";
    public static final String SERVICE_UNAVAILABLE = "service_unavailable";
    // Credence extensions for conditions the spec text does not assign a type.
    public static final String AUTHENTICATION_ERROR = "authentication_error";
    public static final String PERMISSION_ERROR = "permission_error";

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", type);
        m.put("code", code);
        m.put("message", message);
        if (param != null) m.put("param", param);
        return m;
    }

    /** Lenient decode used by the SDK: tolerate missing fields rather than hide the real failure. */
    public static ApiError fromJson(Map<?, ?> m) {
        return new ApiError(str(m.get("type")), str(m.get("code")), str(m.get("message")), str(m.get("param")));
    }

    private static String str(Object o) {
        return o instanceof String s ? s : null;
    }
}
