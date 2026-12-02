package dev.credence.server.domain;

/**
 * Port to a payment service provider. Every operation carries an idempotency key and every implementation
 * must honour it: the same key must never create a second charge. That contract, not a lock, is what makes
 * a retry after a timeout safe.
 */
public interface Gateway {
    enum Outcome {
        APPROVED,
        DECLINED,
        /** The call may or may not have taken effect (timeout, connection reset). The only safe move is to ask again with the same key. */
        UNKNOWN
    }

    record Card(String number, String expMonth, String expYear, String cardNumberType, String cryptogram) {
        @Override
        public String toString() { return "Card[type=" + cardNumberType + ", number=<redacted>]"; }
    }

    record AuthRequest(String idempotencyKey, Card card, long amount, String currency, String merchantId, boolean captureNow) {}

    record Result(Outcome outcome, String reference, String code, String message) {
        public static Result approved(String ref) { return new Result(Outcome.APPROVED, ref, null, null); }
        public static Result declined(String code, String message) { return new Result(Outcome.DECLINED, null, code, message); }
        public static Result unknown(String message) { return new Result(Outcome.UNKNOWN, null, "gateway_unknown", message); }
    }

    Result authorize(AuthRequest request);

    Result capture(String reference, long amount, String idempotencyKey);

    Result voidAuthorization(String reference, String idempotencyKey);
}
