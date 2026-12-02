package dev.credence.protocol.acp;

import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.JObj;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Wire models for the Agentic Checkout API (ACP checkout spec). Field names, enums and the
 * invariants on amounts follow the published spec; additions are marked "Credence extension".
 *
 * <p>All amounts are integers in minor units. Every model round-trips: {@code fromJson(toJson())}
 * is the identity, which the tests check, so the server and the SDK cannot drift apart.
 */
public final class Checkout {
    private Checkout() {}

    public static final Set<String> STATUSES = Set.of("not_ready_for_payment", "ready_for_payment", "completed", "canceled");
    public static final Set<String> TOTAL_TYPES =
            Set.of("items_base_amount", "items_discount", "subtotal", "discount", "fulfillment", "tax", "fee", "total");
    public static final Set<String> LINK_TYPES = Set.of("terms_of_use", "privacy_policy", "seller_shop_policies");
    /** ACP message codes plus the UCP AP2-extension codes Credence emits. */
    public static final Set<String> MESSAGE_CODES = Set.of(
            "missing", "invalid", "out_of_stock", "payment_declined", "requires_sign_in", "requires_3ds",
            "mandate_required", "agent_missing_key", "mandate_invalid_signature", "mandate_expired",
            "mandate_scope_mismatch", "merchant_authorization_invalid", "merchant_authorization_missing",
            "mandate_replayed", "mandate_constraint_violated");

    private static final Pattern E164 = Pattern.compile("\\+[1-9]\\d{1,14}");
    private static final Pattern COUNTRY = Pattern.compile("[A-Z]{2}");
    private static final Pattern CURRENCY = Pattern.compile("[a-z]{3}");
    private static final Pattern EMAIL = Pattern.compile("[^@\\s]{1,64}@[^@\\s]{1,255}");

    private static void put(Map<String, Object> m, String k, Object v) {
        if (v != null) m.put(k, v);
    }

    private static String phone(JObj o) {
        String p = o.optStr("phone_number", 16);
        if (p != null && !E164.matcher(p).matches()) throw ApiException.invalid("must be an E.164 phone number", o.pathOf("phone_number"));
        return p;
    }

    public static String currency(JObj o, String key) {
        String c = o.reqStr(key, 3);
        if (!CURRENCY.matcher(c).matches()) throw ApiException.invalid("must be a lowercase ISO 4217 currency code", o.pathOf(key));
        return c;
    }

    // ================================================================== value objects

    public record Address(String name, String lineOne, String lineTwo, String city, String state, String country,
                          String postalCode, String phoneNumber) {
        public static Address fromJson(JObj o, boolean stateRequired) {
            String country = o.reqStr("country", 2);
            if (!COUNTRY.matcher(country).matches()) {
                throw ApiException.invalid("must be an ISO 3166-1 alpha-2 country code", o.pathOf("country"));
            }
            return new Address(
                    o.reqStr("name", 256), o.reqStr("line_one", 60), o.optStr("line_two", 60), o.reqStr("city", 60),
                    stateRequired ? o.reqStr("state", 35) : o.optStr("state", 35), country, o.reqStr("postal_code", 20), phone(o));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            m.put("line_one", lineOne);
            put(m, "line_two", lineTwo);
            m.put("city", city);
            put(m, "state", state);
            m.put("country", country);
            m.put("postal_code", postalCode);
            put(m, "phone_number", phoneNumber);
            return m;
        }
    }

    public record Buyer(String name, String email, String phoneNumber) {
        public static Buyer fromJson(JObj o) {
            String email = o.reqStr("email", 256);
            if (!EMAIL.matcher(email).matches()) throw ApiException.invalid("must be an email address", o.pathOf("email"));
            return new Buyer(o.reqStr("name", 256), email, phone(o));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            m.put("email", email);
            put(m, "phone_number", phoneNumber);
            return m;
        }
    }

    public record Item(String id, long quantity) {
        public static Item fromJson(JObj o) {
            return new Item(o.reqStr("id", 128), o.reqLong("quantity", 1, 1000));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("quantity", quantity);
            return m;
        }
    }

    public record PaymentProvider(String provider, List<String> supportedPaymentMethods) {
        public static PaymentProvider fromJson(JObj o) {
            return new PaymentProvider(o.reqStr("provider", 32), o.optStrList("supported_payment_methods", 8, 32));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("provider", provider);
            m.put("supported_payment_methods", supportedPaymentMethods);
            return m;
        }
    }

    public record PaymentData(String token, String provider, Address billingAddress) {
        public static PaymentData fromJson(JObj o) {
            JObj b = o.optObj("billing_address");
            return new PaymentData(o.reqStr("token", 512), o.reqStr("provider", 32), b == null ? null : Address.fromJson(b, false));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("token", token);
            m.put("provider", provider);
            if (billingAddress != null) m.put("billing_address", billingAddress.toJson());
            return m;
        }

        /** Tokens are bearer credentials: never print them. */
        @Override
        public String toString() {
            return "PaymentData[provider=" + provider + ", token=<redacted>]";
        }
    }

    /** Credence extension: who is acting, and what they were asked to do, as the platform reports it. */
    public record AgentContext(String agentId, String intentSummary) {
        public static AgentContext fromJson(JObj o) {
            return new AgentContext(o.reqStr("id", 128), o.optStr("intent_summary", 1000));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", agentId);
            put(m, "intent_summary", intentSummary);
            return m;
        }
    }

    /** UCP AP2 extension block on complete requests. */
    public record Ap2Request(String checkoutMandate, String paymentMandate) {
        public static Ap2Request fromJson(JObj o) {
            return new Ap2Request(o.optStr("checkout_mandate", 64_000), o.optStr("payment_mandate", 64_000));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            put(m, "checkout_mandate", checkoutMandate);
            put(m, "payment_mandate", paymentMandate);
            return m;
        }
    }

    // ================================================================== money

    public record LineItem(String id, Item item, long baseAmount, long discount, long subtotal, long tax, long total) {
        public static LineItem fromJson(JObj o) {
            return new LineItem(
                    o.reqStr("id", 128), Item.fromJson(o.reqObj("item")), o.reqLong("base_amount", 0, Long.MAX_VALUE / 4),
                    o.reqLong("discount", 0, Long.MAX_VALUE / 4), o.reqLong("subtotal", 0, Long.MAX_VALUE / 4),
                    o.reqLong("tax", 0, Long.MAX_VALUE / 4), o.reqLong("total", 0, Long.MAX_VALUE / 4));
        }

        /** The arithmetic the spec requires; a violation is a server bug, so it is an IllegalStateException. */
        public void checkInvariants() {
            if (subtotal != baseAmount - discount) throw new IllegalStateException("line item " + id + ": subtotal != base_amount - discount");
            if (total != subtotal + tax) throw new IllegalStateException("line item " + id + ": total != subtotal + tax");
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("item", item.toJson());
            m.put("base_amount", baseAmount);
            m.put("discount", discount);
            m.put("subtotal", subtotal);
            m.put("tax", tax);
            m.put("total", total);
            return m;
        }
    }

    public record Total(String type, String displayText, long amount) {
        public static Total fromJson(JObj o) {
            return new Total(o.reqOneOf("type", TOTAL_TYPES), o.reqStr("display_text", 256), o.reqLong("amount", 0, Long.MAX_VALUE / 4));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", type);
            m.put("display_text", displayText);
            m.put("amount", amount);
            return m;
        }
    }

    /** Enforces the cross-total identities the spec defines. */
    public static void checkTotals(List<Total> totals) {
        Map<String, Long> by = new LinkedHashMap<>();
        for (Total t : totals) by.merge(t.type(), t.amount(), Long::sum);
        long base = by.getOrDefault("items_base_amount", 0L);
        long disc = by.getOrDefault("items_discount", 0L);
        if (by.containsKey("subtotal") && by.get("subtotal") != base - disc) {
            throw new IllegalStateException("totals: subtotal != items_base_amount - items_discount");
        }
        if (by.containsKey("total")) {
            long expected = base - disc - by.getOrDefault("discount", 0L) + by.getOrDefault("fulfillment", 0L)
                    + by.getOrDefault("tax", 0L) + by.getOrDefault("fee", 0L);
            if (by.get("total") != expected) throw new IllegalStateException("totals: total does not equal the sum of its parts");
        }
    }

    // ================================================================== fulfillment

    public sealed interface FulfillmentOption permits Shipping, Digital {
        String id();

        long subtotal();

        long tax();

        long total();

        Map<String, Object> toJson();

        static FulfillmentOption fromJson(JObj o) {
            return switch (o.reqOneOf("type", Set.of("shipping", "digital"))) {
                case "shipping" -> new Shipping(
                        o.reqStr("id", 128), o.reqStr("title", 256), o.optStr("subtitle", 256), o.optStr("carrier", 128),
                        o.optTime("earliest_delivery_time"), o.optTime("latest_delivery_time"),
                        o.reqLong("subtotal", 0, Long.MAX_VALUE / 4), o.reqLong("tax", 0, Long.MAX_VALUE / 4),
                        o.reqLong("total", 0, Long.MAX_VALUE / 4));
                default -> new Digital(
                        o.reqStr("id", 128), o.reqStr("title", 256), o.optStr("subtitle", 256),
                        o.reqLong("subtotal", 0, Long.MAX_VALUE / 4), o.reqLong("tax", 0, Long.MAX_VALUE / 4),
                        o.reqLong("total", 0, Long.MAX_VALUE / 4));
            };
        }
    }

    public record Shipping(String id, String title, String subtitle, String carrier, Instant earliestDelivery,
                           Instant latestDelivery, long subtotal, long tax, long total) implements FulfillmentOption {
        @Override
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", "shipping");
            m.put("id", id);
            m.put("title", title);
            put(m, "subtitle", subtitle);
            put(m, "carrier", carrier);
            if (earliestDelivery != null) m.put("earliest_delivery_time", earliestDelivery.toString());
            if (latestDelivery != null) m.put("latest_delivery_time", latestDelivery.toString());
            m.put("subtotal", subtotal);
            m.put("tax", tax);
            m.put("total", total);
            return m;
        }
    }

    public record Digital(String id, String title, String subtitle, long subtotal, long tax, long total)
            implements FulfillmentOption {
        @Override
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", "digital");
            m.put("id", id);
            m.put("title", title);
            put(m, "subtitle", subtitle);
            m.put("subtotal", subtotal);
            m.put("tax", tax);
            m.put("total", total);
            return m;
        }
    }

    // ================================================================== messages, links, order

    public sealed interface Message permits InfoMessage, ErrorMessage {
        Map<String, Object> toJson();

        static Message fromJson(JObj o) {
            String contentType = o.optOneOf("content_type", Set.of("plain", "markdown"));
            String ct = contentType == null ? "plain" : contentType;
            return switch (o.reqOneOf("type", Set.of("info", "error"))) {
                case "info" -> new InfoMessage(o.reqStr("param", 256), ct, o.reqStr("content", 2000));
                default -> new ErrorMessage(o.reqStr("code", 64), o.optStr("param", 256), ct, o.reqStr("content", 2000));
            };
        }
    }

    public record InfoMessage(String param, String contentType, String content) implements Message {
        @Override
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", "info");
            m.put("param", param);
            m.put("content_type", contentType);
            m.put("content", content);
            return m;
        }
    }

    public record ErrorMessage(String code, String param, String contentType, String content) implements Message {
        public ErrorMessage {
            if (!MESSAGE_CODES.contains(code)) throw new IllegalArgumentException("unknown message code: " + code);
        }

        public static ErrorMessage of(String code, String param, String content) {
            return new ErrorMessage(code, param, "plain", content);
        }

        @Override
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", "error");
            m.put("code", code);
            put(m, "param", param);
            m.put("content_type", contentType);
            m.put("content", content);
            return m;
        }
    }

    public record Link(String type, String url) {
        public static Link fromJson(JObj o) {
            return new Link(o.reqOneOf("type", LINK_TYPES), o.reqStr("url", 2048));
        }

        public Map<String, Object> toJson() {
            return new LinkedHashMap<>(Map.of("type", type, "url", url));
        }
    }

    public record Order(String id, String checkoutSessionId, String permalinkUrl, String status) {
        public static Order fromJson(JObj o) {
            return new Order(o.reqStr("id", 128), o.reqStr("checkout_session_id", 128), o.reqStr("permalink_url", 2048), o.optStr("status", 32));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("checkout_session_id", checkoutSessionId);
            m.put("permalink_url", permalinkUrl);
            put(m, "status", status); // Credence extension: lets an agent see "manual_review" without a webhook
            return m;
        }
    }

    // ================================================================== the session

    public record CheckoutSession(
            String id, Buyer buyer, String status, String currency, List<LineItem> lineItems, Address fulfillmentAddress,
            List<FulfillmentOption> fulfillmentOptions, String fulfillmentOptionId, List<Total> totals, List<Message> messages,
            List<Link> links, PaymentProvider paymentProvider, Order order, Map<String, Object> ap2, Instant expiresAt) {

        public static CheckoutSession fromJson(JObj o) {
            JObj buyer = o.optObj("buyer");
            JObj addr = o.optObj("fulfillment_address");
            JObj pp = o.optObj("payment_provider");
            JObj order = o.optObj("order");
            JObj ap2 = o.optObj("ap2");
            List<LineItem> lines = new ArrayList<>();
            for (JObj l : o.optObjList("line_items", 100)) lines.add(LineItem.fromJson(l));
            List<FulfillmentOption> opts = new ArrayList<>();
            for (JObj f : o.optObjList("fulfillment_options", 20)) opts.add(FulfillmentOption.fromJson(f));
            List<Total> totals = new ArrayList<>();
            for (JObj t : o.optObjList("totals", 20)) totals.add(Total.fromJson(t));
            List<Message> messages = new ArrayList<>();
            for (JObj m : o.optObjList("messages", 50)) messages.add(Message.fromJson(m));
            List<Link> links = new ArrayList<>();
            for (JObj l : o.optObjList("links", 10)) links.add(Link.fromJson(l));
            return new CheckoutSession(
                    o.reqStr("id", 128), buyer == null ? null : Buyer.fromJson(buyer), o.reqOneOf("status", STATUSES),
                    Checkout.currency(o, "currency"), lines, addr == null ? null : Address.fromJson(addr, true), opts,
                    o.optStr("fulfillment_option_id", 128), totals, messages, links,
                    pp == null ? null : PaymentProvider.fromJson(pp), order == null ? null : Order.fromJson(order),
                    ap2 == null ? null : ap2.raw(), o.optTime("expires_at"));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            if (buyer != null) m.put("buyer", buyer.toJson());
            m.put("status", status);
            m.put("currency", currency);
            m.put("line_items", lineItems.stream().map(LineItem::toJson).toList());
            if (fulfillmentAddress != null) m.put("fulfillment_address", fulfillmentAddress.toJson());
            m.put("fulfillment_options", fulfillmentOptions.stream().map(FulfillmentOption::toJson).toList());
            put(m, "fulfillment_option_id", fulfillmentOptionId);
            m.put("totals", totals.stream().map(Total::toJson).toList());
            m.put("messages", messages.stream().map(Message::toJson).toList());
            m.put("links", links.stream().map(Link::toJson).toList());
            if (paymentProvider != null) m.put("payment_provider", paymentProvider.toJson());
            if (order != null) m.put("order", order.toJson());
            if (ap2 != null && !ap2.isEmpty()) m.put("ap2", ap2);
            if (expiresAt != null) m.put("expires_at", expiresAt.toString());
            return m;
        }

        public long totalAmount() {
            return totals.stream().filter(t -> t.type().equals("total")).mapToLong(Total::amount).findFirst().orElse(0L);
        }
    }

    // ================================================================== requests

    public record CreateRequest(Buyer buyer, List<Item> items, Address fulfillmentAddress, AgentContext agent) {
        public static CreateRequest fromJson(JObj o) {
            JObj b = o.optObj("buyer");
            JObj a = o.optObj("fulfillment_address");
            JObj ag = o.optObj("agent");
            List<Item> items = new ArrayList<>();
            for (JObj i : o.reqObjList("items", 1, 50)) items.add(Item.fromJson(i));
            rejectDuplicateItems(items, o);
            return new CreateRequest(b == null ? null : Buyer.fromJson(b), items, a == null ? null : Address.fromJson(a, true),
                    ag == null ? null : AgentContext.fromJson(ag));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            if (buyer != null) m.put("buyer", buyer.toJson());
            m.put("items", items.stream().map(Item::toJson).toList());
            if (fulfillmentAddress != null) m.put("fulfillment_address", fulfillmentAddress.toJson());
            if (agent != null) m.put("agent", agent.toJson());
            return m;
        }
    }

    public record UpdateRequest(Buyer buyer, List<Item> items, Address fulfillmentAddress, String fulfillmentOptionId) {
        public static UpdateRequest fromJson(JObj o) {
            JObj b = o.optObj("buyer");
            JObj a = o.optObj("fulfillment_address");
            List<Item> items = null;
            if (o.has("items")) {
                items = new ArrayList<>();
                for (JObj i : o.reqObjList("items", 1, 50)) items.add(Item.fromJson(i));
                rejectDuplicateItems(items, o);
            }
            UpdateRequest r = new UpdateRequest(b == null ? null : Buyer.fromJson(b), items,
                    a == null ? null : Address.fromJson(a, true), o.optStr("fulfillment_option_id", 128));
            if (r.buyer == null && r.items == null && r.fulfillmentAddress == null && r.fulfillmentOptionId == null) {
                throw ApiException.invalid("at least one of buyer, items, fulfillment_address, fulfillment_option_id is required", "$");
            }
            return r;
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            if (buyer != null) m.put("buyer", buyer.toJson());
            if (items != null) m.put("items", items.stream().map(Item::toJson).toList());
            if (fulfillmentAddress != null) m.put("fulfillment_address", fulfillmentAddress.toJson());
            put(m, "fulfillment_option_id", fulfillmentOptionId);
            return m;
        }
    }

    public record CompleteRequest(Buyer buyer, PaymentData paymentData, Ap2Request ap2, AgentContext agent) {
        public static CompleteRequest fromJson(JObj o) {
            JObj b = o.optObj("buyer");
            JObj ap2 = o.optObj("ap2");
            JObj ag = o.optObj("agent");
            return new CompleteRequest(b == null ? null : Buyer.fromJson(b), PaymentData.fromJson(o.reqObj("payment_data")),
                    ap2 == null ? null : Ap2Request.fromJson(ap2), ag == null ? null : AgentContext.fromJson(ag));
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            if (buyer != null) m.put("buyer", buyer.toJson());
            m.put("payment_data", paymentData.toJson());
            if (ap2 != null) m.put("ap2", ap2.toJson());
            if (agent != null) m.put("agent", agent.toJson());
            return m;
        }
    }

    private static void rejectDuplicateItems(List<Item> items, JObj o) {
        Set<String> seen = new java.util.HashSet<>();
        for (int i = 0; i < items.size(); i++) {
            if (!seen.add(items.get(i).id())) {
                throw ApiException.invalid("duplicate item id; merge quantities into one entry", o.pathOf("items") + "[" + i + "].id");
            }
        }
    }
}
