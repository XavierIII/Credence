package dev.credence.server.domain;

import dev.credence.protocol.json.Json;
import dev.credence.protocol.json.JsonParseException;
import dev.credence.protocol.sign.Signing;
import dev.credence.server.platform.Config;
import dev.credence.server.platform.Metrics;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A machine-payable resource using the HTTP "Payment" authentication scheme (the Machine Payments Protocol line of work):
 * the server answers 402 with a challenge, the client pays and retries with a credential, the server answers 200 with a receipt.
 *
 * <p>Design points that matter for security:
 * <ul>
 *   <li><b>Stateless challenge binding.</b> The challenge {@code id} is an HMAC over every challenge parameter. A client cannot
 *       alter the amount, currency, recipient or expiry and keep a valid id, and the server needs no table of issued challenges.</li>
 *   <li><b>Single use.</b> A paid challenge id is remembered until it expires; replaying the credential never pays (or serves) twice.</li>
 *   <li><b>Token bound to the challenge.</b> The payer creates its delegated payment with {@code allowance.checkout_session_id}
 *       equal to the challenge id, so a token cannot be spent on any other challenge.</li>
 *   <li><b>Every failure is a 402 with a fresh challenge</b> and an RFC 9457 problem body, so a client can always recover by re-paying.</li>
 * </ul>
 * Simplified relative to the IETF draft: one payment method ("credence"), one intent ("charge"), integer minor-unit amounts.
 */
public final class MppService {
    public record Result(int status, Map<String, String> headers, Map<String, Object> body) {}

    private static final Duration CHALLENGE_TTL = Duration.ofMinutes(5);
    private static final String REALM = "credence-mpp";

    private final Config cfg;
    private final Clock clock;
    private final Vault vault;
    private final Gateway gateway;
    private final Evidence evidence;
    private final Metrics metrics;
    private final long priceMinor;
    private final String currency;
    private final Map<String, Instant> paid = new HashMap<>();

    public MppService(Config cfg, Clock clock, Vault vault, Gateway gateway, Evidence evidence, Metrics metrics, long priceMinor, String currency) {
        this.cfg = cfg; this.clock = clock; this.vault = vault; this.gateway = gateway; this.evidence = evidence; this.metrics = metrics;
        this.priceMinor = priceMinor; this.currency = currency;
    }

    public Result handle(String authorization, String resource) {
        Instant now = clock.instant();
        if (authorization == null || !authorization.regionMatches(true, 0, "Payment ", 0, 8)) return challenge(now, null, null);
        Map<String, Object> cred;
        try {
            Object parsed = Json.parse(Signing.b64urlDecode(authorization.substring(8).trim()));
            if (!(parsed instanceof Map<?, ?>)) return challenge(now, "malformed-credential", "credential must be a JSON object");
            @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) parsed;
            cred = m;
        } catch (IllegalArgumentException | JsonParseException e) {
            return challenge(now, "malformed-credential", "credential is not base64url JSON");
        }
        if (!(cred.get("challenge") instanceof Map<?, ?> ch) || !(cred.get("payload") instanceof Map<?, ?> payload)) {
            return challenge(now, "malformed-credential", "credential needs challenge and payload");
        }
        String id = str(ch.get("id")), realm = str(ch.get("realm")), method = str(ch.get("method")), intent = str(ch.get("intent")),
                request = str(ch.get("request")), expires = str(ch.get("expires")), token = str(payload.get("token"));
        if (id == null || realm == null || method == null || intent == null || request == null || expires == null || token == null) {
            return challenge(now, "malformed-credential", "credential is missing fields");
        }
        // 1. The challenge must be ours and unmodified.
        if (!Signing.constantTimeEquals(id, challengeId(realm, method, intent, request, expires))) {
            return challenge(now, "invalid-challenge", "challenge was not issued by this server or was modified");
        }
        Instant exp;
        try { exp = Instant.parse(expires); } catch (java.time.format.DateTimeParseException e) { return challenge(now, "invalid-challenge", "bad expiry"); }
        if (!exp.isAfter(now)) return challenge(now, "challenge-expired", "challenge expired; pay the new one");

        long amount;
        String cur;
        try {
            @SuppressWarnings("unchecked") Map<String, Object> req = (Map<String, Object>) Json.parse(Signing.b64urlDecode(request));
            amount = (Long) req.get("amount");
            cur = (String) req.get("currency");
        } catch (RuntimeException e) {
            return challenge(now, "invalid-challenge", "request is not decodable");
        }

        // 2. Single use. Claim before charging so concurrent replays cannot both pay.
        synchronized (paid) {
            paid.values().removeIf(e -> e.isBefore(now));
            if (paid.putIfAbsent(id, exp) != null) { metrics.inc("mpp_payments_total", "result", "replay"); return challenge(now, "challenge-used", "this challenge was already paid"); }
        }

        // 3. The token must be bound to exactly this challenge, merchant, currency and amount.
        var entry = vault.findAny(token).orElse(null);
        String problem = entry == null ? "unknown payment token" : vault.usabilityProblem(entry, id, cfg.merchantId(), cur, amount);
        if (problem != null) { unclaim(id); metrics.inc("mpp_payments_total", "result", "bad_token"); return challenge(now, "payment-required", problem); }

        Gateway.Result r = gateway.authorize(new Gateway.AuthRequest("mpp_" + id + "_" + Signing.sha256B64url(token).substring(0, 16), vault.unseal(entry), amount, cur, cfg.merchantId(), true));
        if (r.outcome() != Gateway.Outcome.APPROVED) {
            // Declined: free the challenge for another attempt. Unknown: leave it claimed, since the charge may have happened.
            if (r.outcome() == Gateway.Outcome.DECLINED) { unclaim(id); vault.recordFailure(entry); }
            metrics.inc("mpp_payments_total", "result", r.outcome().name().toLowerCase());
            return challenge(now, r.outcome() == Gateway.Outcome.DECLINED ? "payment-declined" : "payment-pending", String.valueOf(r.message()));
        }
        vault.markSpent(entry);
        evidence.append(cfg.merchantId(), id, "mpp_payment", Map.of("reference", r.reference(), "amount", amount, "currency", cur, "resource", resource));
        metrics.inc("mpp_payments_total", "result", "paid");

        Map<String, Object> receipt = new LinkedHashMap<>();
        receipt.put("status", "success");
        receipt.put("method", "credence");
        receipt.put("reference", r.reference());
        receipt.put("challenge_id", id);
        receipt.put("amount", amount);
        receipt.put("currency", cur);
        receipt.put("timestamp", now.toString());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("resource", resource);
        body.put("data", Map.of("btc_usd_minor", 9_650_000L, "as_of", now.toString())); // illustrative payload
        return new Result(200, Map.of("Payment-Receipt", Signing.b64url(Json.canonical(receipt).getBytes(StandardCharsets.UTF_8)), "Cache-Control", "private"), body);
    }

    private void unclaim(String id) { synchronized (paid) { paid.remove(id); } }

    private Result challenge(Instant now, String problemType, String detail) {
        Instant expires = now.plus(CHALLENGE_TTL);
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("amount", priceMinor);
        req.put("currency", currency);
        req.put("recipient", cfg.merchantId());
        String request = Signing.b64url(Json.canonical(req).getBytes(StandardCharsets.UTF_8));
        String exp = expires.toString();
        String id = challengeId(REALM, "credence", "charge", request, exp);
        String header = "Payment id=\"" + id + "\", realm=\"" + REALM + "\", method=\"credence\", intent=\"charge\", request=\"" + request + "\", expires=\"" + exp + "\"";
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", "https://credence.dev/problems/" + (problemType == null ? "payment-required" : problemType));
        body.put("title", "Payment Required");
        body.put("status", 402L);
        if (detail != null) body.put("detail", detail);
        return new Result(402, Map.of("WWW-Authenticate", header, "Cache-Control", "no-store"), body);
    }

    private String challengeId(String realm, String method, String intent, String request, String expires) {
        String input = String.join("|", realm, method, intent, request, expires);
        return Signing.b64url(Signing.hmacSha256(cfg.mppSecret(), input.getBytes(StandardCharsets.UTF_8)));
    }

    private static String str(Object o) { return o instanceof String s && !s.isEmpty() && s.length() < 4096 ? s : null; }
}
