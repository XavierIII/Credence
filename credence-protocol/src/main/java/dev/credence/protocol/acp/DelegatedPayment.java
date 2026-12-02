package dev.credence.protocol.acp;

import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.JObj;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Wire models for the ACP Delegated Payment spec: an agent platform hands a PSP a payment
 * credential together with an {@code allowance} (a one-time, amount-capped, merchant-and-session
 * scoped permission to charge it) and receives an opaque vault token ({@code vt_...}) in return.
 *
 * <p>The card number, CVC and cryptogram are secrets. These records redact them in {@code toString}
 * so an accidental log line, exception message or debugger dump cannot leak them.
 */
public final class DelegatedPayment {
    private DelegatedPayment() {}

    public static final Set<String> CARD_NUMBER_TYPES = Set.of("fpan", "network_token");
    public static final Set<String> RISK_ACTIONS = Set.of("blocked", "manual_review", "authorized");
    public static final Set<String> FUNDING_TYPES = Set.of("credit", "debit", "prepaid");

    private static void put(Map<String, Object> m, String k, Object v) {
        if (v != null) m.put(k, v);
    }

    public record PaymentMethod(
            String cardNumberType, String number, String expMonth, String expYear, String name, String cvc,
            String cryptogram, String eciValue, List<String> checksPerformed, String iin, String displayCardFundingType,
            String displayWalletType, String displayBrand, String displayLast4, Map<String, Object> metadata) {

        public static PaymentMethod fromJson(JObj o) {
            o.reqOneOf("type", Set.of("card"));
            String type = o.reqOneOf("card_number_type", CARD_NUMBER_TYPES);
            String number = o.reqStr("number", 19);
            if (!CardNumbers.allDigits(number)) throw ApiException.invalid("invalid_card", "number must contain digits only", o.pathOf("number"));
            String month = o.optStr("exp_month", 2);
            if (month != null && (!CardNumbers.allDigits(month) || Integer.parseInt(month) < 1 || Integer.parseInt(month) > 12)) {
                throw ApiException.invalid("invalid_card", "exp_month must be 1-12", o.pathOf("exp_month"));
            }
            String year = o.optStr("exp_year", 4);
            if (year != null && (!CardNumbers.allDigits(year) || year.length() != 4)) {
                throw ApiException.invalid("invalid_card", "exp_year must be 4 digits", o.pathOf("exp_year"));
            }
            String cvc = o.optStr("cvc", 4);
            if (cvc != null && !CardNumbers.allDigits(cvc)) throw ApiException.invalid("invalid_card", "cvc must contain digits only", o.pathOf("cvc"));
            String iin = o.optStr("iin", 6);
            String last4 = o.optStr("display_last4", 4);
            return new PaymentMethod(
                    type, number, month, year, o.optStr("name", 256), cvc, o.optStr("cryptogram", 256), o.optStr("eci_value", 8),
                    o.optStrList("checks_performed", 10, 32), iin, o.optOneOf("display_card_funding_type", FUNDING_TYPES),
                    o.optStr("display_wallet_type", 64), o.optStr("display_brand", 32), last4, o.optMetadata("metadata", 50));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", "card");
            m.put("card_number_type", cardNumberType);
            m.put("number", number);
            put(m, "exp_month", expMonth);
            put(m, "exp_year", expYear);
            put(m, "name", name);
            put(m, "cvc", cvc);
            put(m, "cryptogram", cryptogram);
            put(m, "eci_value", eciValue);
            if (checksPerformed != null && !checksPerformed.isEmpty()) m.put("checks_performed", checksPerformed);
            put(m, "iin", iin);
            put(m, "display_card_funding_type", displayCardFundingType);
            put(m, "display_wallet_type", displayWalletType);
            put(m, "display_brand", displayBrand);
            put(m, "display_last4", displayLast4);
            m.put("metadata", metadata == null ? Map.of() : metadata);
            return m;
        }

        @Override
        public String toString() {
            return "PaymentMethod[type=" + cardNumberType + ", number=<redacted>, cvc=<redacted>, cryptogram=<redacted>]";
        }
    }

    public record Allowance(String reason, long maxAmount, String currency, String checkoutSessionId, String merchantId,
                            Instant expiresAt) {
        public static Allowance fromJson(JObj o) {
            return new Allowance(
                    o.reqOneOf("reason", Set.of("one_time")), o.reqLong("max_amount", 1, Long.MAX_VALUE / 4), Checkout.currency(o, "currency"),
                    o.reqStr("checkout_session_id", 256), o.reqStr("merchant_id", 256), o.reqTime("expires_at"));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("reason", reason);
            m.put("max_amount", maxAmount);
            m.put("currency", currency);
            m.put("checkout_session_id", checkoutSessionId);
            m.put("merchant_id", merchantId);
            m.put("expires_at", expiresAt.toString());
            return m;
        }
    }

    public record RiskSignal(String type, long score, String action) {
        public static RiskSignal fromJson(JObj o) {
            return new RiskSignal(o.reqStr("type", 64), o.reqLong("score", 0, 1_000_000), o.reqOneOf("action", RISK_ACTIONS));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", type);
            m.put("score", score);
            m.put("action", action);
            return m;
        }
    }

    public record Request(PaymentMethod paymentMethod, Allowance allowance, Checkout.Address billingAddress,
                          List<RiskSignal> riskSignals, Map<String, Object> metadata) {
        public static Request fromJson(JObj o) {
            JObj b = o.optObj("billing_address");
            List<RiskSignal> signals = new ArrayList<>();
            for (JObj s : o.reqObjList("risk_signals", 0, 50)) signals.add(RiskSignal.fromJson(s));
            if (!o.has("metadata")) throw ApiException.invalid("is required", o.pathOf("metadata"));
            return new Request(PaymentMethod.fromJson(o.reqObj("payment_method")), Allowance.fromJson(o.reqObj("allowance")),
                    b == null ? null : Checkout.Address.fromJson(b, false), signals, o.optMetadata("metadata", 50));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("payment_method", paymentMethod.toJson());
            m.put("allowance", allowance.toJson());
            if (billingAddress != null) m.put("billing_address", billingAddress.toJson());
            m.put("risk_signals", riskSignals.stream().map(RiskSignal::toJson).toList());
            m.put("metadata", metadata == null ? Map.of() : metadata);
            return m;
        }
    }

    public record Response(String id, Instant created, Map<String, Object> metadata) {
        public static Response fromJson(JObj o) {
            return new Response(o.reqStr("id", 128), o.reqTime("created"), o.optMetadata("metadata", 50));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("created", created.toString());
            m.put("metadata", metadata == null ? Map.of() : metadata);
            return m;
        }
    }
}
