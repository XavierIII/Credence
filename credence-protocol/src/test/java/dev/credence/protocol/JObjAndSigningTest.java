package dev.credence.protocol;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.json.JObj;
import dev.credence.protocol.sign.Signing;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

class JObjAndSigningTest {
    private static final byte[] SECRET = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

    private static String paramOf(Runnable r) {
        ApiException e = assertThrows(ApiException.class, r::run);
        assertEquals(400, e.status());
        assertEquals("invalid_request", e.error().type());
        return e.error().param();
    }

    @Test
    void validationErrorsCarryJsonPaths() {
        JObj o = JObj.parse("{\"items\":[{\"id\":\"sku\",\"quantity\":1},{\"id\":\"b\",\"quantity\":0}],\"x\":{\"n\":\"s\"}}");
        assertEquals("$.items[1].quantity", paramOf(() -> o.reqObjList("items", 1, 10).get(1).reqLong("quantity", 1, 100)));
        assertEquals("$.x.n", paramOf(() -> o.reqObj("x").reqLong("n", 0, 1)));
        assertEquals("$.missing", paramOf(() -> o.reqStr("missing", 5)));
        assertEquals("$.items", paramOf(() -> o.reqObjList("items", 3, 10)));
        assertEquals("$", paramOf(() -> JObj.parse("[1]")));
        assertEquals("$", paramOf(() -> JObj.parse("{\"a\":1,\"a\":2}")));
    }

    @Test
    void amountsMustBeIntegers() {
        JObj o = JObj.parse("{\"amount\":0.30,\"ok\":300,\"big\":99999999999}");
        assertEquals("$.amount", paramOf(() -> o.reqLong("amount", 0, 1_000_000)));
        assertEquals(300, o.reqLong("ok", 0, 1_000_000));
        assertEquals("$.big", paramOf(() -> o.reqLong("big", 0, 1_000_000)));
    }

    @Test
    void stringBoundsAndEnumsAndTimes() {
        JObj o = JObj.parse("{\"s\":\"abcdef\",\"e\":\"card\",\"t\":\"2026-12-01T10:00:00+02:00\",\"bad\":\"yesterday\",\"empty\":\"\"}");
        assertEquals("$.s", paramOf(() -> o.reqStr("s", 3)));
        assertEquals("$.empty", paramOf(() -> o.reqStr("empty", 3)));
        assertEquals("$.e", paramOf(() -> o.reqOneOf("e", Set.of("bank"))));
        assertEquals("card", o.reqOneOf("e", Set.of("card")));
        assertEquals(Instant.parse("2026-12-01T08:00:00Z"), o.reqTime("t"));
        assertEquals("$.bad", paramOf(() -> o.reqTime("bad")));
        assertNull(o.optStr("nope", 3));
    }

    @Test
    void metadataIsBounded() {
        JObj ok = JObj.parse("{\"m\":{\"a\":\"x\",\"b\":1,\"c\":true}}");
        assertEquals(3, ok.optMetadata("m", 5).size());
        assertEquals("$.m", paramOf(() -> ok.optMetadata("m", 2)));
        JObj nested = JObj.parse("{\"m\":{\"a\":{\"deep\":1}}}");
        assertEquals("$.m.a", paramOf(() -> nested.optMetadata("m", 5)));
    }

    @Test
    void requestSignatureVerifies() {
        byte[] body = "{\"items\":[]}".getBytes(StandardCharsets.UTF_8);
        String ts = "2026-12-01T12:00:00Z";
        String sig = Signing.signRequest(SECRET, ts, body);
        Duration tol = Duration.ofMinutes(5);
        assertEquals(Signing.Result.OK, Signing.verifyRequest(SECRET, ts, body, sig, NOW, tol));
        assertEquals(Signing.Result.OK, Signing.verifyRequest(SECRET, ts, body, sig, NOW.plusSeconds(299), tol));
        assertEquals(Signing.Result.OUTSIDE_TOLERANCE, Signing.verifyRequest(SECRET, ts, body, sig, NOW.plusSeconds(301), tol));
        assertEquals(Signing.Result.OUTSIDE_TOLERANCE, Signing.verifyRequest(SECRET, ts, body, sig, NOW.minusSeconds(301), tol));
        assertEquals(Signing.Result.MISMATCH, Signing.verifyRequest(SECRET, ts, "{\"items\":[1]}".getBytes(StandardCharsets.UTF_8), sig, NOW, tol));
        assertEquals(Signing.Result.MALFORMED_TIMESTAMP, Signing.verifyRequest(SECRET, "soon", body, sig, NOW, tol));
        assertEquals(Signing.Result.MALFORMED_SIGNATURE, Signing.verifyRequest(SECRET, ts, body, "!!not base64!!", NOW, tol));
        byte[] other = "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8);
        assertEquals(Signing.Result.MISMATCH, Signing.verifyRequest(other, ts, body, sig, NOW, tol));
    }

    @Test
    void timestampIsBoundIntoTheSignature() {
        // Re-using a captured signature with a fresher timestamp must fail: the timestamp is MACed.
        byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
        String sig = Signing.signRequest(SECRET, "2026-12-01T11:58:00Z", body);
        assertEquals(
                Signing.Result.MISMATCH,
                Signing.verifyRequest(SECRET, "2026-12-01T12:00:00Z", body, sig, NOW, Duration.ofMinutes(5)));
    }

    @Test
    void shortSecretsAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> Signing.signRequest(new byte[8], "t", new byte[0]));
    }

    @Test
    void webhookSignatureVerifiesAndSupportsRotation() {
        byte[] body = "{\"type\":\"order_created\"}".getBytes(StandardCharsets.UTF_8);
        String header = Signing.webhookSignature(SECRET, NOW.getEpochSecond(), body);
        Duration tol = Duration.ofMinutes(5);
        assertEquals(Signing.Result.OK, Signing.verifyWebhook(SECRET, header, body, NOW, tol));
        assertEquals(Signing.Result.OUTSIDE_TOLERANCE, Signing.verifyWebhook(SECRET, header, body, NOW.plusSeconds(3600), tol));
        assertEquals(Signing.Result.MISMATCH, Signing.verifyWebhook(SECRET, header, "{}".getBytes(StandardCharsets.UTF_8), NOW, tol));
        assertEquals(Signing.Result.MALFORMED_SIGNATURE, Signing.verifyWebhook(SECRET, "garbage", body, NOW, tol));
        assertEquals(Signing.Result.MALFORMED_SIGNATURE, Signing.verifyWebhook(SECRET, null, body, NOW, tol));
        // During rotation the sender signs with old and new secrets; either verifies.
        byte[] newSecret = "ffffffffffffffffffffffffffffffff".getBytes(StandardCharsets.UTF_8);
        String oldSig = Signing.webhookSignature(SECRET, NOW.getEpochSecond(), body);
        String newSig = Signing.webhookSignature(newSecret, NOW.getEpochSecond(), body);
        String both = oldSig + ",v1=" + newSig.substring(newSig.indexOf("v1=") + 3);
        assertEquals(Signing.Result.OK, Signing.verifyWebhook(SECRET, both, body, NOW, tol));
        assertEquals(Signing.Result.OK, Signing.verifyWebhook(newSecret, both, body, NOW, tol));
    }

    @Test
    void base64urlIsStrict() {
        assertEquals("_-8", Signing.b64url(new byte[] {(byte) 0xff, (byte) 0xef}));
        assertThrows(IllegalArgumentException.class, () -> Signing.b64urlDecode("ab=="));
        assertThrows(IllegalArgumentException.class, () -> Signing.b64urlDecode("a+b/"));
        assertTrue(Signing.constantTimeEquals("abc", "abc"));
        assertTrue(!Signing.constantTimeEquals("abc", "abd"));
        assertEquals(43, Signing.sha256B64url("x").length());
    }
}
