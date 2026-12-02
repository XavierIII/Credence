package dev.credence.server.domain;

import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.Json;
import dev.credence.protocol.sign.Signing;
import dev.credence.server.platform.Ids;
import dev.credence.server.platform.Log;
import dev.credence.server.platform.Metrics;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Transactional-outbox style webhooks: an event is recorded when state changes and delivered afterwards, at least once,
 * with exponential backoff, a signature header and a dead-letter state. Consumers must dedupe on {@code id}.
 *
 * <p>In production the outbox row is written in the same database transaction as the state change; here both live in memory,
 * so the guarantee demonstrated is the delivery protocol, not crash durability.
 */
public final class Webhooks {
    public interface Transport {
        /** @return the HTTP status code */
        int post(String url, Map<String, String> headers, byte[] body) throws IOException;
    }

    public record Endpoint(String url, byte[] secret) {}

    public static final class Event {
        public final String id, merchantId, type;
        public final Map<String, Object> data;
        public final Instant created;
        int attempts;
        Instant nextAttempt;
        String status = "pending";
        String lastError;

        Event(String id, String merchantId, String type, Map<String, Object> data, Instant created) {
            this.id = id; this.merchantId = merchantId; this.type = type; this.data = data; this.created = created; this.nextAttempt = created;
        }

        public synchronized Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("type", type);
            m.put("created_at", created.toString());
            m.put("data", data);
            return m;
        }

        public synchronized Map<String, Object> deliveryJson() {
            Map<String, Object> m = toJson();
            m.put("status", status);
            m.put("attempts", (long) attempts);
            if (lastError != null) m.put("last_error", lastError);
            return m;
        }

        public synchronized String status() { return status; }
        public synchronized int attempts() { return attempts; }
    }

    static final int MAX_ATTEMPTS = 8;
    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");

    private final Clock clock;
    private final Transport transport;
    private final Metrics metrics;
    private final Log log;
    private final boolean allowLoopback;
    private final Map<String, Endpoint> endpoints = new ConcurrentHashMap<>();
    private final List<Event> events = new ArrayList<>();

    public Webhooks(Clock clock, Transport transport, Metrics metrics, Log log, boolean allowLoopback) {
        this.clock = clock; this.transport = transport; this.metrics = metrics; this.log = log; this.allowLoopback = allowLoopback;
    }

    // ------------------------------------------------------------------ registration with an SSRF policy

    public Endpoint register(String merchantId, String url, byte[] secret) {
        validateUrl(url, allowLoopback);
        if (secret.length < 16) throw ApiException.invalid("must be at least 16 bytes", "$.secret");
        Endpoint e = new Endpoint(url, secret);
        endpoints.put(merchantId, e);
        return e;
    }

    /**
     * SSRF policy: https only (loopback http allowed in sandbox), no userinfo, no private/link-local/metadata IP literals.
     * Hostnames are re-checked after DNS resolution at delivery time, which narrows but cannot fully close rebinding races.
     */
    public static void validateUrl(String url, boolean allowLoopback) {
        URI u;
        try { u = new URI(url); } catch (java.net.URISyntaxException e) { throw ApiException.invalid("must be a valid URL", "$.url"); }
        String host = u.getHost();
        if (host == null || u.getUserInfo() != null) throw ApiException.invalid("must be an absolute URL without credentials", "$.url");
        boolean loopback = isLoopbackName(host);
        String scheme = u.getScheme() == null ? "" : u.getScheme();
        if (!scheme.equals("https") && !(allowLoopback && loopback && scheme.equals("http"))) {
            throw ApiException.invalid("must use https", "$.url");
        }
        if (loopback) {
            if (!allowLoopback) throw ApiException.invalid("loopback addresses are not allowed", "$.url");
            return;
        }
        String literal = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
        if (IPV4.matcher(literal).matches() || literal.contains(":")) {
            try {
                if (forbidden(InetAddress.getByName(literal))) throw ApiException.invalid("private or link-local addresses are not allowed", "$.url");
            } catch (UnknownHostException e) {
                throw ApiException.invalid("must be a valid address", "$.url");
            }
        }
    }

    private static boolean isLoopbackName(String host) {
        String h = host.toLowerCase();
        return h.equals("localhost") || h.equals("127.0.0.1") || h.equals("[::1]") || h.startsWith("127.");
    }

    static boolean forbidden(InetAddress a) {
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress() || a.isMulticastAddress()) return true;
        byte[] b = a.getAddress();
        if (b.length == 16 && (b[0] & 0xfe) == 0xfc) return true; // fc00::/7 unique local
        return b.length == 4 && (b[0] & 0xff) == 100 && (b[1] & 0xc0) == 64; // 100.64.0.0/10 carrier-grade NAT
    }

    // ------------------------------------------------------------------ outbox

    public Event publish(String merchantId, String type, Map<String, Object> data) {
        Event e = new Event(Ids.event(), merchantId, type, data, clock.instant());
        synchronized (events) { events.add(e); }
        metrics.inc("webhook_events_total", "type", type);
        return e;
    }

    public List<Event> events(String merchantId) {
        synchronized (events) { return events.stream().filter(e -> e.merchantId.equals(merchantId)).toList(); }
    }

    /** Attempts every due event once. @return how many were delivered in this pass. */
    public int dispatchDue(Instant now) {
        List<Event> due;
        synchronized (events) {
            due = events.stream().filter(e -> { synchronized (e) { return e.status.equals("pending") && !e.nextAttempt.isAfter(now); } }).toList();
        }
        int delivered = 0;
        for (Event e : due) if (deliver(e, now)) delivered++;
        return delivered;
    }

    private boolean deliver(Event e, Instant now) {
        Endpoint ep = endpoints.get(e.merchantId);
        if (ep == null) { // nothing to deliver to yet; keep the event
            synchronized (e) { e.nextAttempt = now.plus(Duration.ofMinutes(1)); }
            return false;
        }
        byte[] body = Json.canonical(e.toJson()).getBytes(StandardCharsets.UTF_8);
        Map<String, String> headers = Map.of("Content-Type", "application/json", "Credence-Signature", Signing.webhookSignature(ep.secret(), now.getEpochSecond(), body));
        String error = null;
        boolean ok = false;
        try { // the network call happens with no monitor held
            int status = transport.post(ep.url(), headers, body);
            if (status >= 200 && status < 300) ok = true; else error = "HTTP " + status;
        } catch (IOException | RuntimeException ex) {
            error = ex.getClass().getSimpleName();
        }
        synchronized (e) {
            e.attempts++;
            if (ok) {
                e.status = "delivered";
                e.lastError = null;
                metrics.inc("webhook_deliveries_total", "result", "delivered");
                return true;
            }
            e.lastError = error;
            if (e.attempts >= MAX_ATTEMPTS) {
                e.status = "dead";
                metrics.inc("webhook_deliveries_total", "result", "dead");
                log.error("webhook_dead", "event_id", e.id, "merchant_id", e.merchantId, "error", error);
            } else {
                e.nextAttempt = now.plus(backoff(e.attempts));
                metrics.inc("webhook_deliveries_total", "result", "retry");
            }
            return false;
        }
    }

    /** 30s, 60s, 2m, 4m ... capped at 1h. */
    static Duration backoff(int attempts) {
        long seconds = Math.min(3600, 30L << Math.min(attempts - 1, 10));
        return Duration.ofSeconds(seconds);
    }

    /** Default transport: JDK HttpClient, short timeouts, redirects off (a redirect is an SSRF bypass), DNS result re-checked. */
    public static Transport httpTransport(boolean allowLoopback) {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER).build();
        return (url, headers, body) -> {
            URI uri = URI.create(url);
            if (!(allowLoopback && isLoopbackName(uri.getHost()))) {
                for (InetAddress a : InetAddress.getAllByName(uri.getHost())) {
                    if (forbidden(a)) throw new IOException("destination resolves to a forbidden address");
                }
            }
            HttpRequest.Builder b = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).POST(HttpRequest.BodyPublishers.ofByteArray(body));
            headers.forEach(b::header);
            try {
                return client.send(b.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
        };
    }
}
