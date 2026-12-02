package dev.credence.protocol.mandate;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Constraint vocabulary for open mandates, and the evaluator.
 *
 * <p>Fail-closed: a constraint whose {@code type} this verifier does not know is a violation, never
 * ignored. Silently skipping a constraint you cannot evaluate is how a "$50 limit" becomes unlimited.
 *
 * <p>Vocabulary (Credence's own, loosely modelled on AP2's open-mandate constraint types):
 * <ul>
 *   <li>{@code checkout.allowed_merchants} {allowed: [merchant ids]}</li>
 *   <li>{@code checkout.line_items} {items: [{id, max_quantity}]}: every cart line must be listed and within its max</li>
 *   <li>{@code payment.amount} {currency, max}: per-transaction ceiling</li>
 *   <li>{@code payment.allowed_payees} {allowed: [payee ids]}</li>
 *   <li>{@code payment.budget} {currency, max}: cumulative ceiling, enforced by the server's spend ledger</li>
 * </ul>
 */
public final class Constraints {
    private Constraints() {}

    public static final Set<String> CHECKOUT_TYPES = Set.of("checkout.allowed_merchants", "checkout.line_items");
    public static final Set<String> PAYMENT_TYPES = Set.of("payment.amount", "payment.allowed_payees", "payment.budget");

    // ------------------------------------------------------------------ builders

    public static Map<String, Object> allowedMerchants(String... merchantIds) {
        return typed("checkout.allowed_merchants", "allowed", List.of(merchantIds));
    }

    public static Map<String, Object> lineItems(Map<String, Long> maxQuantityBySku) {
        List<Object> items = new ArrayList<>();
        maxQuantityBySku.forEach((id, max) -> {
            Map<String, Object> i = new LinkedHashMap<>();
            i.put("id", id);
            i.put("max_quantity", max);
            items.add(i);
        });
        return typed("checkout.line_items", "items", items);
    }

    public static Map<String, Object> maxAmount(String currency, long max) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "payment.amount");
        m.put("currency", currency);
        m.put("max", max);
        return m;
    }

    public static Map<String, Object> allowedPayees(String... payees) {
        return typed("payment.allowed_payees", "allowed", List.of(payees));
    }

    public static Map<String, Object> budget(String currency, long max) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "payment.budget");
        m.put("currency", currency);
        m.put("max", max);
        return m;
    }

    private static Map<String, Object> typed(String type, String key, Object value) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", type);
        m.put(key, value);
        return m;
    }

    // ------------------------------------------------------------------ evaluation

    /** What the closed mandate and the live checkout say is about to happen. Null fields are not asserted. */
    public record Facts(String merchantId, Map<String, Long> quantityBySku, String payee, String currency, Long amount) {}

    /** A cumulative cap the caller must enforce against its ledger (this class is stateless). */
    public record Budget(String currency, long max) {}

    public record Evaluation(Optional<String> violation, List<Budget> budgets) {}

    /**
     * @param allowedTypes which constraint families this mandate may carry; others are a scope error
     */
    public static Evaluation evaluate(Object constraints, Set<String> allowedTypes, Facts f) {
        List<Budget> budgets = new ArrayList<>();
        if (!(constraints instanceof List<?> list)) return fail("constraints must be an array");
        for (Object o : list) {
            if (!(o instanceof Map<?, ?> c)) return fail("constraint must be an object");
            Object type = c.get("type");
            if (!(type instanceof String t) || !allowedTypes.contains(t)) return fail("unsupported constraint type: " + type);
            Optional<String> v = switch (t) {
                case "checkout.allowed_merchants" -> inSet(c.get("allowed"), f.merchantId(), "merchant not permitted");
                case "payment.allowed_payees" -> inSet(c.get("allowed"), f.payee(), "payee not permitted");
                case "checkout.line_items" -> lineItemCheck(c.get("items"), f.quantityBySku());
                case "payment.amount" -> amountCheck(c, f);
                case "payment.budget" -> {
                    if (!(c.get("max") instanceof Long max) || !(c.get("currency") instanceof String cur)) yield Optional.of("malformed budget");
                    if (!cur.equals(f.currency())) yield Optional.of("budget currency mismatch");
                    budgets.add(new Budget(cur, max));
                    yield Optional.empty();
                }
                default -> Optional.of("unsupported constraint type: " + t);
            };
            if (v.isPresent()) return new Evaluation(v, List.of());
        }
        return new Evaluation(Optional.empty(), budgets);
    }

    private static Evaluation fail(String why) {
        return new Evaluation(Optional.of(why), List.of());
    }

    private static Optional<String> inSet(Object allowed, String value, String message) {
        if (!(allowed instanceof List<?> l) || value == null) return Optional.of(message);
        return l.contains(value) ? Optional.empty() : Optional.of(message);
    }

    private static Optional<String> lineItemCheck(Object items, Map<String, Long> cart) {
        if (!(items instanceof List<?> l) || cart == null) return Optional.of("line items not permitted");
        Map<String, Long> max = new HashMap<>();
        for (Object o : l) {
            if (o instanceof Map<?, ?> m && m.get("id") instanceof String id && m.get("max_quantity") instanceof Long q) max.put(id, q);
            else return Optional.of("malformed line_items constraint");
        }
        for (Map.Entry<String, Long> e : cart.entrySet()) {
            Long allowed = max.get(e.getKey());
            if (allowed == null) return Optional.of("item " + e.getKey() + " is not permitted");
            if (e.getValue() > allowed) return Optional.of("quantity of " + e.getKey() + " exceeds " + allowed);
        }
        return Optional.empty();
    }

    private static Optional<String> amountCheck(Map<?, ?> c, Facts f) {
        if (!(c.get("max") instanceof Long max) || !(c.get("currency") instanceof String cur)) return Optional.of("malformed amount constraint");
        if (!cur.equals(f.currency())) return Optional.of("amount currency mismatch");
        if (f.amount() == null || f.amount() > max) return Optional.of("amount exceeds per-transaction limit");
        return Optional.empty();
    }
}
