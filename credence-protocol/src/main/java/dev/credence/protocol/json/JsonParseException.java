package dev.credence.protocol.json;

/** Thrown when input is not strictly valid JSON (see {@link Json}). */
public final class JsonParseException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int offset;

    public JsonParseException(String message, int offset) {
        super(message + " at offset " + offset);
        this.offset = offset;
    }

    public int offset() {
        return offset;
    }
}
