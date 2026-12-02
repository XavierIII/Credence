package dev.credence.protocol.sign;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Request and webhook signing plus the small crypto helpers the protocol layer shares.
 *
 * <p>The ACP specs say a {@code Signature} header carries a "base64 signature of the request body"
 * and a {@code Timestamp} header carries an RFC 3339 time, but leave the algorithm to the parties.
 * Credence chooses HMAC-SHA256 over {@code Timestamp + "\n" + body}. Binding the timestamp into the
 * MAC means an attacker cannot replay a captured body under a fresh timestamp, and checking the
 * timestamp against a tolerance window bounds how long a captured request stays replayable.
 */
public final class Signing {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private Signing() {}

    public enum Result {
        OK,
        MALFORMED_TIMESTAMP,
        OUTSIDE_TOLERANCE,
        MALFORMED_SIGNATURE,
        MISMATCH
    }

    // ------------------------------------------------------------------ primitives

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        if (key.length < 16) throw new IllegalArgumentException("signing secrets must be at least 16 bytes");
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sha256(String utf8) {
        return sha256(utf8.getBytes(StandardCharsets.UTF_8));
    }

    public static String sha256Hex(String utf8) {
        return HexFormat.of().formatHex(sha256(utf8));
    }

    /** SHA-256 of the string's UTF-8 bytes, base64url without padding (the encoding SD-JWT and AP2 use). */
    public static String sha256B64url(String utf8) {
        return b64url(sha256(utf8));
    }

    public static String b64url(byte[] data) {
        return B64URL.encodeToString(data);
    }

    public static byte[] b64urlDecode(String s) {
        if (s.indexOf('=') >= 0) throw new IllegalArgumentException("padding is not allowed in base64url");
        try {
            return Base64.getUrlDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("invalid base64url");
        }
    }

    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    public static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    public static String randomB64url(int nBytes) {
        byte[] b = new byte[nBytes];
        RANDOM.nextBytes(b);
        return b64url(b);
    }

    // ------------------------------------------------------------------ API request signatures

    public static String signRequest(byte[] secret, String timestamp, byte[] body) {
        return Base64.getEncoder().encodeToString(hmacSha256(secret, signingInput(timestamp, body)));
    }

    public static Result verifyRequest(
            byte[] secret, String timestamp, byte[] body, String signature, Instant now, Duration tolerance) {
        Instant ts;
        try {
            ts = OffsetDateTime.parse(timestamp).toInstant();
        } catch (DateTimeParseException | NullPointerException e) {
            return Result.MALFORMED_TIMESTAMP;
        }
        if (Duration.between(ts, now).abs().compareTo(tolerance) > 0) return Result.OUTSIDE_TOLERANCE;
        byte[] provided;
        try {
            provided = Base64.getDecoder().decode(signature);
        } catch (IllegalArgumentException | NullPointerException e) {
            return Result.MALFORMED_SIGNATURE;
        }
        byte[] expected = hmacSha256(secret, signingInput(timestamp, body));
        return MessageDigest.isEqual(expected, provided) ? Result.OK : Result.MISMATCH;
    }

    private static byte[] signingInput(String timestamp, byte[] body) {
        byte[] ts = timestamp.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[ts.length + 1 + body.length];
        System.arraycopy(ts, 0, out, 0, ts.length);
        out[ts.length] = '\n';
        System.arraycopy(body, 0, out, ts.length + 1, body.length);
        return out;
    }

    // ------------------------------------------------------------------ webhook signatures

    /** Header value {@code t=<epoch seconds>,v1=<hex hmac of "t.body">}. */
    public static String webhookSignature(byte[] secret, long epochSeconds, byte[] body) {
        return "t=" + epochSeconds + ",v1=" + HexFormat.of().formatHex(hmacSha256(secret, webhookInput(epochSeconds, body)));
    }

    /** Accepts several {@code v1=} values so a signing secret can be rotated without dropping events. */
    public static Result verifyWebhook(byte[] secret, String header, byte[] body, Instant now, Duration tolerance) {
        if (header == null) return Result.MALFORMED_SIGNATURE;
        long t = -1;
        java.util.List<String> candidates = new java.util.ArrayList<>();
        for (String part : header.split(",")) {
            String p = part.trim();
            if (p.startsWith("t=")) {
                try {
                    t = Long.parseLong(p.substring(2));
                } catch (NumberFormatException e) {
                    return Result.MALFORMED_TIMESTAMP;
                }
            } else if (p.startsWith("v1=")) {
                candidates.add(p.substring(3));
            }
        }
        if (t < 0 || candidates.isEmpty()) return Result.MALFORMED_SIGNATURE;
        if (Duration.between(Instant.ofEpochSecond(t), now).abs().compareTo(tolerance) > 0) return Result.OUTSIDE_TOLERANCE;
        byte[] expected = hmacSha256(secret, webhookInput(t, body));
        for (String c : candidates) {
            try {
                if (MessageDigest.isEqual(expected, HexFormat.of().parseHex(c))) return Result.OK;
            } catch (IllegalArgumentException e) {
                // a malformed candidate simply does not match
            }
        }
        return Result.MISMATCH;
    }

    private static byte[] webhookInput(long t, byte[] body) {
        byte[] prefix = (t + ".").getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[prefix.length + body.length];
        System.arraycopy(prefix, 0, out, 0, prefix.length);
        System.arraycopy(body, 0, out, prefix.length, body.length);
        return out;
    }
}
