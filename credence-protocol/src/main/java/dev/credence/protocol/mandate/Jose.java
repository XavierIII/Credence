package dev.credence.protocol.mandate;

import dev.credence.protocol.json.Json;
import dev.credence.protocol.sign.Signing;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Minimal JWS (RFC 7515) compact serialization with ES256 only (RFC 7518 section 3.4).
 *
 * <p>Deliberately not a general JOSE library. The algorithm is fixed by the verifier, never read
 * from the token header: a header claiming {@code none}, {@code HS256} or any other algorithm is
 * rejected, which closes the classic algorithm-confusion attacks by construction.
 */
public final class Jose {
    private Jose() {}

    public static final String ALG = "ES256";

    /** A signature or structure failure. Messages are safe to log; they never contain token contents. */
    public static final class JoseException extends Exception {
        public JoseException(String message) {
            super(message);
        }
    }

    public record Jws(Map<String, Object> header, Map<String, Object> payload, String signingInput, byte[] signature) {}

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("P-256 unavailable", e);
        }
    }

    // ------------------------------------------------------------------ JWK (RFC 7517 / 7518 section 6.2)

    public static Map<String, Object> toJwk(PublicKey key) {
        ECPublicKey k = (ECPublicKey) key;
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", Signing.b64url(fixed32(k.getW().getAffineX())));
        jwk.put("y", Signing.b64url(fixed32(k.getW().getAffineY())));
        return jwk;
    }

    /** RFC 7638 thumbprint: SHA-256 over the canonical required members. Used as a stable key id. */
    public static String thumbprint(PublicKey key) {
        Map<String, Object> j = toJwk(key);
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("crv", j.get("crv"));
        req.put("kty", j.get("kty"));
        req.put("x", j.get("x"));
        req.put("y", j.get("y"));
        return Signing.sha256B64url(Json.canonical(req));
    }

    public static PublicKey fromJwk(Object jwkObj) throws JoseException {
        if (!(jwkObj instanceof Map<?, ?> jwk)) throw new JoseException("jwk must be an object");
        if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) throw new JoseException("jwk must be EC P-256");
        if (jwk.containsKey("d")) throw new JoseException("jwk must not contain private key material");
        try {
            byte[] x = Signing.b64urlDecode(String.valueOf(jwk.get("x")));
            byte[] y = Signing.b64urlDecode(String.valueOf(jwk.get("y")));
            if (x.length != 32 || y.length != 32) throw new JoseException("jwk coordinates must be 32 bytes");
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
            // The JCA validates that the point is on the curve when the key is used; check it eagerly.
            ECPoint w = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
            if (!onCurve(w, spec)) throw new JoseException("jwk point is not on the P-256 curve");
            return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, spec));
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new JoseException("invalid jwk");
        }
    }

    private static boolean onCurve(ECPoint w, ECParameterSpec spec) {
        BigInteger p = ((java.security.spec.ECFieldFp) spec.getCurve().getField()).getP();
        BigInteger x = w.getAffineX();
        BigInteger y = w.getAffineY();
        if (x.signum() < 0 || y.signum() < 0 || x.compareTo(p) >= 0 || y.compareTo(p) >= 0) return false;
        BigInteger lhs = y.multiply(y).mod(p);
        BigInteger rhs = x.pow(3).add(spec.getCurve().getA().multiply(x)).add(spec.getCurve().getB()).mod(p);
        return lhs.equals(rhs);
    }

    private static byte[] fixed32(BigInteger v) {
        byte[] b = v.toByteArray();
        if (b.length == 32) return b;
        byte[] out = new byte[32];
        if (b.length > 32) System.arraycopy(b, b.length - 32, out, 0, 32); // strip sign byte
        else System.arraycopy(b, 0, out, 32 - b.length, b.length);
        return out;
    }

    // ------------------------------------------------------------------ sign / verify

    public static String sign(Map<String, Object> extraHeader, Map<String, Object> payload, PrivateKey key) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", ALG);
        if (extraHeader != null) {
            extraHeader.forEach((k, v) -> {
                if (!k.equals("alg")) header.put(k, v);
            });
        }
        String input = Signing.b64url(Json.canonical(header).getBytes(StandardCharsets.UTF_8)) + "."
                + Signing.b64url(Json.canonical(payload).getBytes(StandardCharsets.UTF_8));
        try {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initSign(key);
            s.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + Signing.b64url(s.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    /** Raw ES256 over an ASCII signing input; the building block for detached JWS. Returns the 64-byte P1363 signature. */
    public static byte[] signRaw(String signingInput, PrivateKey key) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initSign(key);
            s.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    public static boolean verifyRaw(String signingInput, byte[] signature, PublicKey key) {
        try {
            if (signature.length != 64) return false;
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initVerify(key);
            s.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return s.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Parses structure only. Does not verify; call {@link #verify}. */
    public static Jws parse(String compact) throws JoseException {
        if (compact == null || compact.length() > 100_000) throw new JoseException("token missing or too large");
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) throw new JoseException("not a compact JWS");
        try {
            Object h = Json.parse(Signing.b64urlDecode(parts[0]));
            Object p = Json.parse(Signing.b64urlDecode(parts[1]));
            byte[] sig = Signing.b64urlDecode(parts[2]);
            if (!(h instanceof Map<?, ?>) || !(p instanceof Map<?, ?>)) throw new JoseException("header and payload must be objects");
            @SuppressWarnings("unchecked")
            Map<String, Object> header = (Map<String, Object>) h;
            @SuppressWarnings("unchecked")
            Map<String, Object> payload = (Map<String, Object>) p;
            if (!ALG.equals(header.get("alg"))) throw new JoseException("unsupported alg; only ES256 is accepted");
            if (header.containsKey("crit")) throw new JoseException("crit headers are not supported");
            if (sig.length != 64) throw new JoseException("ES256 signature must be 64 bytes");
            return new Jws(header, payload, parts[0] + "." + parts[1], sig);
        } catch (dev.credence.protocol.json.JsonParseException | IllegalArgumentException e) {
            throw new JoseException("malformed token");
        }
    }

    public static boolean verify(Jws jws, PublicKey key) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initVerify(key);
            s.update(jws.signingInput().getBytes(StandardCharsets.US_ASCII));
            return s.verify(jws.signature());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static Jws parseAndVerify(String compact, PublicKey key) throws JoseException {
        Jws jws = parse(compact);
        if (!verify(jws, key)) throw new JoseException("signature verification failed");
        return jws;
    }

    /** Equal-length compare helper for tests. */
    static boolean same(byte[] a, byte[] b) {
        return Arrays.equals(a, b);
    }
}
