package dev.credence.server.domain;

import dev.credence.protocol.acp.Checkout;
import dev.credence.protocol.error.ApiException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Deterministic pricing: the same cart, address and option always produce the same totals, in integer minor units,
 * with every identity the ACP spec states checked before the quote leaves this class.
 *
 * <p>Rules (sandbox merchant): 10% off the base amount of a line at 5+ units; tax is rounded half-up on the discounted
 * subtotal; standard shipping is free from 10000 subtotal; shipping is not taxed; ships to US and CA only.
 */
public final class Pricing {
    private Pricing() {}

    static final Set<String> SHIP_TO = Set.of("US", "CA");

    public record Quote(String currency, List<Checkout.LineItem> lines, List<Checkout.FulfillmentOption> options,
                        List<Checkout.Total> totals, boolean allDigital, List<Checkout.Message> messages, String selectedOptionId) {}

    public static Quote price(Catalog catalog, List<Checkout.Item> items, Checkout.Address address, String selectedOptionId) {
        List<Checkout.LineItem> lines = new ArrayList<>();
        String currency = null;
        boolean allDigital = true;
        long base = 0, disc = 0, sub = 0, tax = 0;
        for (int i = 0; i < items.size(); i++) {
            Checkout.Item it = items.get(i);
            Catalog.Product p = catalog.find(it.id())
                    .orElseThrow(() -> ApiException.unprocessable("item_not_found", "unknown item " + it.id(), "$.items"));
            if (currency == null) currency = p.currency();
            else if (!currency.equals(p.currency())) throw ApiException.unprocessable("mixed_currency", "all items must share one currency", "$.items");
            allDigital &= p.digital();
            long lineBase = Math.multiplyExact(p.unitAmount(), it.quantity());
            long lineDisc = it.quantity() >= 5 ? lineBase / 10 : 0;
            long lineSub = lineBase - lineDisc;
            long lineTax = roundHalfUp(Math.multiplyExact(lineSub, (long) p.taxBps()), 10_000);
            Checkout.LineItem li = new Checkout.LineItem("li_" + (i + 1), it, lineBase, lineDisc, lineSub, lineTax, lineSub + lineTax);
            li.checkInvariants();
            lines.add(li);
            base += lineBase; disc += lineDisc; sub += lineSub; tax += lineTax;
        }

        List<Checkout.Message> messages = new ArrayList<>();
        List<Checkout.FulfillmentOption> options = new ArrayList<>();
        if (allDigital) {
            options.add(new Checkout.Digital("digital_email", "Delivered by email", null, 0, 0, 0));
        } else if (address != null && !SHIP_TO.contains(address.country())) {
            messages.add(Checkout.ErrorMessage.of("invalid", "$.fulfillment_address.country", "We only ship to US and CA"));
        } else if (address != null) {
            long std = sub >= 10_000 ? 0 : 500;
            options.add(new Checkout.Shipping("ship_standard", "Standard shipping", "5-7 business days", "UPS", null, null, std, 0, std));
            options.add(new Checkout.Shipping("ship_express", "Express shipping", "1-2 business days", "UPS", null, null, 1500, 0, 1500));
        }

        long fulfillment = 0;
        boolean optionSelected = false;
        String sel = selectedOptionId == null && allDigital ? "digital_email" : selectedOptionId; // a digital cart has exactly one option
        if (sel != null) {
            for (Checkout.FulfillmentOption o : options) {
                if (o.id().equals(sel)) { fulfillment = o.total(); optionSelected = true; }
            }
            if (!optionSelected && !options.isEmpty()) {
                messages.add(Checkout.ErrorMessage.of("invalid", "$.fulfillment_option_id", "Unknown fulfillment option"));
            }
        }

        List<Checkout.Total> totals = new ArrayList<>();
        totals.add(new Checkout.Total("items_base_amount", "Items", base));
        if (disc > 0) totals.add(new Checkout.Total("items_discount", "Volume discount", disc));
        totals.add(new Checkout.Total("subtotal", "Subtotal", sub));
        if (optionSelected) totals.add(new Checkout.Total("fulfillment", "Shipping", fulfillment));
        totals.add(new Checkout.Total("tax", "Tax", tax));
        totals.add(new Checkout.Total("total", "Total", sub + fulfillment + tax));
        Checkout.checkTotals(totals);
        return new Quote(currency, lines, options, totals, allDigital, messages, optionSelected ? sel : null);
    }

    static long roundHalfUp(long numerator, long denominator) { return (numerator + denominator / 2) / denominator; }
}
