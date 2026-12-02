package dev.credence.sdk;

/**
 * Every failure a call can produce, as one type with machine-readable fields. {@code status} is 0 for failures before any
 * HTTP response (network, timeout). Branch on {@link #code()} or {@link #retryable()}, never on the message text.
 */
public final class CredenceException extends RuntimeException {
    private final int status;
    private final String type;
    private final String code;
    private final String param;
    private final String requestId;
    private final Long retryAfterSeconds;

    public CredenceException(int status, String type, String code, String message, String param, String requestId, Long retryAfterSeconds, Throwable cause) {
        super(message + (requestId == null ? "" : " (request " + requestId + ")"), cause);
        this.status = status;
        this.type = type;
        this.code = code;
        this.param = param;
        this.requestId = requestId;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public int status() { return status; }
    public String type() { return type; }
    public String code() { return code; }
    /** JSONPath of the offending request field, when the server could name one. */
    public String param() { return param; }
    /** Quote this to support: it finds the server-side log line. */
    public String requestId() { return requestId; }
    public Long retryAfterSeconds() { return retryAfterSeconds; }

    /** True for failures where repeating the identical request may succeed. The client already retried these; this reports the final state. */
    public boolean retryable() {
        return status == 0 || status == 429 || status >= 500 || "idempotency_in_flight".equals(code);
    }
}
