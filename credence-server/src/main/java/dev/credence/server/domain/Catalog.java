package dev.credence.server.domain;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/** Product catalog and stock. Stock is reserved all-or-nothing at completion, never at cart time, so abandoned carts hold nothing. */
public final class Catalog {
    public record Product(String id, String name, long unitAmount, String currency, int taxBps, boolean digital) {}

    private final Map<String, Product> products = new LinkedHashMap<>();
    private final Map<String, Long> stock = new LinkedHashMap<>();

    public Catalog add(Product p, long inStock) {
        products.put(p.id(), p);
        stock.put(p.id(), inStock);
        return this;
    }

    public static Catalog sandbox() {
        return new Catalog()
                .add(new Product("sku_tee", "Organic cotton tee", 2500, "usd", 800, false), 1000)
                .add(new Product("sku_socks", "Wool socks", 1200, "usd", 800, false), 1000)
                .add(new Product("sku_ebook", "Payments handbook (ebook)", 900, "usd", 0, true), 1_000_000)
                .add(new Product("sku_laptop", "Developer laptop", 129_900, "usd", 800, false), 25)
                .add(new Product("sku_limited", "Limited print", 5000, "usd", 800, false), 2);
    }

    public Optional<Product> find(String id) { return Optional.ofNullable(products.get(id)); }

    public synchronized long stock(String id) { return stock.getOrDefault(id, 0L); }

    /** Atomically takes every requested quantity or none. */
    public synchronized boolean tryReserve(Map<String, Long> qty) {
        for (var e : qty.entrySet()) if (stock.getOrDefault(e.getKey(), 0L) < e.getValue()) return false;
        qty.forEach((k, v) -> stock.merge(k, -v, Long::sum));
        return true;
    }

    public synchronized void release(Map<String, Long> qty) { qty.forEach((k, v) -> stock.merge(k, v, Long::sum)); }
}
