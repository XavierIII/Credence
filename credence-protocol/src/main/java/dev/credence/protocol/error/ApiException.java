package dev.credence.protocol.error;

import java.util.LinkedHashMap;
import java.util.Map;

/** A failure with a defined HTTP status and error body. Handlers throw it; the HTTP layer renders it. */
public final class ApiException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int status;
    private final ApiError error;
    private final Map<String, String> headers = new LinkedHashMap<>();

    public ApiException(int status, ApiError error) {
        super(error.code() + ": " + error.message());
        this.status = status;
        this.error = error;
    }

    public int status() {
        return status;
    }

    public ApiError error() {
        return error;
    }

    public Map<String, String> headers() {
        return headers;
    }

    public ApiException withHeader(String name, String value) {
        headers.put(name, value);
        return this;
    }

    // ------------------------------------------------------------------ factories

    public static ApiException invalid(String message, String param) {
        return invalid(ApiError.INVALID_REQUEST, message, param);
    }

    public static ApiException invalid(String code, String message, String param) {
        return new ApiException(400, new ApiError(ApiError.INVALID_REQUEST, code, message, param));
    }

    public static ApiException unprocessable(String code, String message, String param) {
        return new ApiException(422, new ApiError(ApiError.INVALID_REQUEST, code, message, param));
    }

    public static ApiException unauthorized(String code, String message) {
        return new ApiException(401, new ApiError(ApiError.AUTHENTICATION_ERROR, code, message, null));
    }

    public static ApiException forbidden(String code, String message) {
        return new ApiException(403, new ApiError(ApiError.PERMISSION_ERROR, code, message, null));
    }

    public static ApiException notFound(String message) {
        return new ApiException(404, new ApiError(ApiError.INVALID_REQUEST, "not_found", message, null));
    }

    public static ApiException methodNotAllowed(String code, String message) {
        return new ApiException(405, new ApiError(ApiError.INVALID_REQUEST, code, message, null));
    }

    public static ApiException conflict(String code, String message) {
        return new ApiException(409, new ApiError(ApiError.INVALID_REQUEST, code, message, null));
    }

    public static ApiException payloadTooLarge(long limitBytes) {
        return new ApiException(
                413, new ApiError(ApiError.INVALID_REQUEST, "payload_too_large", "request body exceeds " + limitBytes + " bytes", null));
    }

    public static ApiException rateLimited(long retryAfterSeconds) {
        return new ApiException(429, new ApiError(ApiError.RATE_LIMIT_EXCEEDED, "rate_limit_exceeded", "too many requests", null))
                .withHeader("Retry-After", Long.toString(Math.max(1, retryAfterSeconds)));
    }

    public static ApiException unavailable(String message, long retryAfterSeconds) {
        return new ApiException(503, new ApiError(ApiError.SERVICE_UNAVAILABLE, "service_unavailable", message, null))
                .withHeader("Retry-After", Long.toString(Math.max(1, retryAfterSeconds)));
    }

    public static ApiException processing(String message) {
        return new ApiException(500, new ApiError(ApiError.PROCESSING_ERROR, "processing_error", message, null));
    }
}
