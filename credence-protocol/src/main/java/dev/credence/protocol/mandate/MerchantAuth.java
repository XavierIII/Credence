package dev.credence.protocol.mandate;

import dev.credence.protocol.json.Json;
import dev.credence.protocol.json.JsonParseException;
import dev.credence.protocol.sign.Signing;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Merchant authorization of a checkout, as a detached JWS (RFC 7515 appendix F, payload omitted) over the RFC 8785
 * canonical form of the checkout without its {@code ap2} block. An agent verifies it against the merchant's published key
 * before it asks a user to sign anything, so the user's mandate commits to prices the merchant demonstrably quoted.
 *
 * <p>Wire form: {@code <b64url header>..<b64url signature>}; the middle (payload) segment is empty.
 */
public final class MerchantAuth {
    private MerchantAuth() {}

    public enum Result { VALID, MALFORMED, UNKNOWN_KEY, BAD_SIGNATURE }

    private static String input(String headerB64, Map<String, Object> checkoutWithoutAp2) {
        return headerB64 + "." + Signing.b64url(Json.canonical(checkoutWithoutAp2).getBytes(StandardCharsets.UTF_8));
    }

    public static String sign(Map<String, Object> checkoutWithoutAp2, PrivateKey key, String kid) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", Jose.ALG);
        header.put("kid", kid);
        String h = Signing.b64url(Json.canonical(header).getBytes(StandardCharsets.UTF_8));
        return h + ".." + Signing.b64url(Jose.signRaw(input(h, checkoutWithoutAp2), key));
    }

    /** @param keys resolves a {@code kid} to the merchant's published key, or null */
    public static Result verify(Map<String, Object> checkoutWithoutAp2, String detachedJws, Function<String, PublicKey> keys) {
        if (detachedJws == null) return Result.MALFORMED;
        String[] p = detachedJws.split("\\.", -1);
        if (p.length != 3 || p[0].isEmpty() || !p[1].isEmpty() || p[2].isEmpty()) return Result.MALFORMED;
        try {
            Object h = Json.parse(Signing.b64urlDecode(p[0]));
            if (!(h instanceof Map<?, ?> hm) || !Jose.ALG.equals(hm.get("alg")) || !(hm.get("kid") instanceof String kid)) return Result.MALFORMED;
            PublicKey key = keys.apply(kid);
            if (key == null) return Result.UNKNOWN_KEY;
            return Jose.verifyRaw(input(p[0], checkoutWithoutAp2), Signing.b64urlDecode(p[2]), key) ? Result.VALID : Result.BAD_SIGNATURE;
        } catch (IllegalArgumentException | JsonParseException e) {
            return Result.MALFORMED;
        }
    }
}
