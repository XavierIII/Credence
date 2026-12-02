package dev.credence.protocol;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.credence.protocol.acp.CardNumbers;
import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.json.Json;
import java.util.List;
import org.junit.jupiter.api.Test;

class AcpModelsTest {
    private static final String ADDR =
            "{\"name\":\"Ada Lovelace\",\"line_one\":\"1 Main St\",\"city\":\"SF\",\"state\":\"CA\",\"country\":\"US\",\"postal_code\":\"94105\"}";

    private static String paramOf(Runnable r) {
        return assertThrows(ApiException.class, r::run).error().param();
    }

    @Test
    void createRequestRoundTrips() {
        String body = "{\"buyer\":{\"name\":\"Ada\",\"email\":\"ada@example.com\"},\"items\":[{\"id\":\"sku_1\",\"quantity\":2}],"
                + "\"fulfillment_address\":" + ADDR + ",\"agent\":{\"id\":\"agent_7\",\"intent_summary\":\"buy socks\"}}";
        Checkout.CreateRequest r = Checkout.CreateRequest.fromJson(JObj.parse(body));
        assertEquals(2, r.items().get(0).quantity());
        String again = Json.canonical(r.toJson());
        assertEquals(r, Checkout.CreateRequest.fromJson(JObj.parse(again)));
    }

    @Test
    void createRequestValidation() {
        assertEquals("$.items", paramOf(() -> Checkout.CreateRequest.fromJson(JObj.parse("{\"items\":[]}"))));
        assertEquals("$.items[1].id", paramOf(() -> Checkout.CreateRequest.fromJson(
                JObj.parse("{\"items\":[{\"id\":\"a\",\"quantity\":1},{\"id\":\"a\",\"quantity\":1}]}"))));
        assertEquals("$.items[0].quantity", paramOf(() -> Checkout.CreateRequest.fromJson(
                JObj.parse("{\"items\":[{\"id\":\"a\",\"quantity\":0}]}"))));
        assertEquals("$.buyer.email", paramOf(() -> Checkout.CreateRequest.fromJson(
                JObj.parse("{\"buyer\":{\"name\":\"A\",\"email\":\"nope\"},\"items\":[{\"id\":\"a\",\"quantity\":1}]}"))));
        assertEquals("$.fulfillment_address.country", paramOf(() -> Checkout.CreateRequest.fromJson(JObj.parse(
                "{\"items\":[{\"id\":\"a\",\"quantity\":1}],\"fulfillment_address\":" + ADDR.replace("\"US\"", "\"usa\"") + "}"))));
    }

    @Test
    void updateRequestNeedsSomething() {
        assertEquals("$", paramOf(() -> Checkout.UpdateRequest.fromJson(JObj.parse("{}"))));
        Checkout.UpdateRequest u = Checkout.UpdateRequest.fromJson(JObj.parse("{\"fulfillment_option_id\":\"ship_std\"}"));
        assertEquals("ship_std", u.fulfillmentOptionId());
    }

    @Test
    void lineItemAndTotalInvariants() {
        Checkout.LineItem ok = new Checkout.LineItem("li_1", new Checkout.Item("a", 1), 1000, 100, 900, 90, 990);
        ok.checkInvariants();
        assertThrows(IllegalStateException.class, () -> new Checkout.LineItem("li_1", new Checkout.Item("a", 1), 1000, 100, 901, 90, 991).checkInvariants());
        assertThrows(IllegalStateException.class, () -> new Checkout.LineItem("li_1", new Checkout.Item("a", 1), 1000, 100, 900, 90, 999).checkInvariants());

        Checkout.checkTotals(List.of(
                new Checkout.Total("items_base_amount", "Items", 1000), new Checkout.Total("items_discount", "Promo", 100),
                new Checkout.Total("subtotal", "Subtotal", 900), new Checkout.Total("fulfillment", "Shipping", 500),
                new Checkout.Total("tax", "Tax", 140), new Checkout.Total("total", "Total", 1540)));
        assertThrows(IllegalStateException.class, () -> Checkout.checkTotals(List.of(
                new Checkout.Total("items_base_amount", "Items", 1000), new Checkout.Total("tax", "Tax", 100),
                new Checkout.Total("total", "Total", 1000))));
    }

    @Test
    void sessionRoundTripsThroughJson() {
        Checkout.CheckoutSession s = new Checkout.CheckoutSession(
                "cs_1", new Checkout.Buyer("Ada", "ada@example.com", "+14155550100"), "ready_for_payment", "usd",
                List.of(new Checkout.LineItem("li_1", new Checkout.Item("sku_1", 1), 1000, 0, 1000, 80, 1080)),
                Checkout.Address.fromJson(JObj.parse(ADDR), true),
                List.of(new Checkout.Shipping("ship_std", "Standard", null, "UPS", null, null, 500, 0, 500),
                        new Checkout.Digital("dig", "Email", null, 0, 0, 0)),
                "ship_std", List.of(new Checkout.Total("total", "Total", 1580)),
                List.of(Checkout.ErrorMessage.of("out_of_stock", "$.items[0]", "sold out"),
                        new Checkout.InfoMessage("$.items[0]", "plain", "only 2 left")),
                List.of(new Checkout.Link("terms_of_use", "https://m.example/terms")), null, null, null, null);
        Checkout.CheckoutSession back = Checkout.CheckoutSession.fromJson(JObj.parse(Json.canonical(s.toJson())));
        assertEquals(s, back);
        assertEquals(1580, back.totalAmount());
    }

    @Test
    void unknownMessageCodeIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> Checkout.ErrorMessage.of("made_up", null, "x"));
    }

    @Test
    void completeRequestRedactsTokenInToString() {
        Checkout.CompleteRequest c = Checkout.CompleteRequest.fromJson(JObj.parse(
                "{\"payment_data\":{\"token\":\"vt_SECRETSECRET\",\"provider\":\"credence\"},\"ap2\":{\"checkout_mandate\":\"a.b.c\"}}"));
        assertFalse(c.toString().contains("vt_SECRETSECRET"));
        assertTrue(c.toString().contains("redacted"));
        assertEquals("a.b.c", c.ap2().checkoutMandate());
    }

    private static final String DELEGATE = "{\"payment_method\":{\"type\":\"card\",\"card_number_type\":\"fpan\",\"number\":\"4242424242424242\","
            + "\"exp_month\":\"12\",\"exp_year\":\"2030\",\"name\":\"Ada\",\"cvc\":\"123\",\"display_last4\":\"4242\",\"metadata\":{}},"
            + "\"allowance\":{\"reason\":\"one_time\",\"max_amount\":2000,\"currency\":\"usd\",\"checkout_session_id\":\"cs_1\","
            + "\"merchant_id\":\"m_1\",\"expires_at\":\"2026-12-01T13:00:00Z\"},"
            + "\"risk_signals\":[{\"type\":\"card_testing\",\"score\":3,\"action\":\"authorized\"}],\"metadata\":{\"source\":\"test\"}}";

    @Test
    void delegatedPaymentParsesAndRedactsSecrets() {
        DelegatedPayment.Request r = DelegatedPayment.Request.fromJson(JObj.parse(DELEGATE));
        assertEquals(2000, r.allowance().maxAmount());
        String s = r.toString();
        assertFalse(s.contains("4242424242424242"));
        assertFalse(s.contains("123"));
        assertEquals(r, DelegatedPayment.Request.fromJson(JObj.parse(Json.canonical(r.toJson()))));
    }

    @Test
    void delegatedPaymentValidation() {
        assertEquals("$.allowance.max_amount", paramOf(() -> DelegatedPayment.Request.fromJson(
                JObj.parse(DELEGATE.replace("\"max_amount\":2000", "\"max_amount\":0")))));
        assertEquals("$.allowance.currency", paramOf(() -> DelegatedPayment.Request.fromJson(
                JObj.parse(DELEGATE.replace("\"usd\"", "\"USD\"")))));
        assertEquals("$.payment_method.number", paramOf(() -> DelegatedPayment.Request.fromJson(
                JObj.parse(DELEGATE.replace("4242424242424242", "4242-4242")))));
        assertEquals("$.payment_method.exp_month", paramOf(() -> DelegatedPayment.Request.fromJson(
                JObj.parse(DELEGATE.replace("\"12\"", "\"13\"")))));
        assertEquals("$.risk_signals[0].action", paramOf(() -> DelegatedPayment.Request.fromJson(
                JObj.parse(DELEGATE.replace("\"authorized\"", "\"maybe\"")))));
    }

    @Test
    void luhnAndBrands() {
        assertTrue(CardNumbers.luhnValid("4242424242424242"));
        assertTrue(CardNumbers.luhnValid("378282246310005"));
        assertFalse(CardNumbers.luhnValid("4242424242424241"));
        assertFalse(CardNumbers.luhnValid("42a2"));
        assertEquals("visa", CardNumbers.brand("4242424242424242"));
        assertEquals("mastercard", CardNumbers.brand("5555555555554444"));
        assertEquals("amex", CardNumbers.brand("378282246310005"));
        assertEquals("discover", CardNumbers.brand("6011111111111117"));
        assertEquals("4242", CardNumbers.last4("4242424242424242"));
    }
}
