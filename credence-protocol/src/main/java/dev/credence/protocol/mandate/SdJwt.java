package dev.credence.protocol.mandate;

import dev.credence.protocol.json.Json;
import dev.credence.protocol.sign.Signing;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Selective-disclosure JWT (IETF draft-ietf-oauth-selective-disclosure-jwt) with key binding.
 *
 * <p>Supported: object-property disclosures {@code [salt, name, value]}, array-element disclosures
 * {@code [salt, value]} referenced as {@code {"...": digest}}, {@code _sd_alg = sha-256}, and a
 * key-binding JWT ({@code typ: kb+jwt}) carrying {@code iat, aud, nonce, sd_hash}.
 *
 * <p>Verification rejects: a disclosure not referenced by any digest, a digest referenced twice,
 * duplicate disclosures, a disclosed name that collides with a plain claim, and {@code _sd} /
 * {@code ...} appearing inside a disclosure value in a way that would shadow structure.
 */
public final class SdJwt {
    private SdJwt() {}

    public record Issued(String jwt, List<String> disclosures) {
        public String serialize(String kbJwt) {
            StringBuilder sb = new StringBuilder(jwt).append('~');
            for (String d : disclosures) sb.append(d).append('~');
            if (kbJwt != null) sb.append(kbJwt);
            return sb.toString();
        }
    }

    /** Builder for the claim set: plain claims, selectively-disclosable properties, and disclosable array elements. */
    public static final class Builder {
        private final Map<String, Object> claims = new LinkedHashMap<>();
        private final List<String> disclosures = new ArrayList<>();
        private final List<String> sd = new ArrayList<>();

        public Builder claim(String name, Object value) {
            claims.put(name, value);
            return this;
        }

        public Builder disclosable(String name, Object value) {
            String d = disclosure(List.of(salt(), name, value));
            disclosures.add(d);
            sd.add(Signing.sha256B64url(d));
            return this;
        }

        /** Adds an array claim whose elements are each individually disclosable. */
        public Builder disclosableArray(String name, List<?> elements) {
            List<Object> arr = new ArrayList<>();
            for (Object e : elements) {
                String d = disclosure(List.of(salt(), e));
                disclosures.add(d);
                arr.add(Map.of("...", Signing.sha256B64url(d)));
            }
            claims.put(name, arr);
            return this;
        }

        public Issued sign(Map<String, Object> header, PrivateKey issuerKey) {
            Map<String, Object> payload = new LinkedHashMap<>(claims);
            if (!sd.isEmpty()) {
                List<String> sorted = new ArrayList<>(sd);
                java.util.Collections.sort(sorted); // sorted digests hide disclosure order
                payload.put("_sd", sorted);
                payload.put("_sd_alg", "sha-256");
            } else if (!disclosures.isEmpty()) {
                payload.put("_sd_alg", "sha-256");
            }
            return new Issued(Jose.sign(header, payload, issuerKey), List.copyOf(disclosures));
        }
    }

    private static String salt() {
        return Signing.randomB64url(16);
    }

    private static String disclosure(List<?> parts) {
        return Signing.b64url(Json.write(parts).getBytes(StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------ parsing / verification

    /** Result of splitting a presentation. {@code kbJwt} is null when the presentation ends with '~'. */
    public record Presentation(String jwt, List<String> disclosures, String kbJwt, String signedPortion) {}

    public static Presentation split(String serialized) throws Jose.JoseException {
        if (serialized == null || serialized.length() > 200_000) throw new Jose.JoseException("presentation missing or too large");
        int last = serialized.lastIndexOf('~');
        if (last < 0) throw new Jose.JoseException("not an SD-JWT presentation");
        String[] parts = serialized.substring(0, last).split("~", -1);
        String kb = serialized.substring(last + 1);
        List<String> disclosures = new ArrayList<>(List.of(parts).subList(1, parts.length));
        for (String d : disclosures) if (d.isEmpty()) throw new Jose.JoseException("empty disclosure");
        return new Presentation(parts[0], disclosures, kb.isEmpty() ? null : kb, serialized.substring(0, last + 1));
    }

    /** The claims after disclosures are substituted in. {@code _sd}, {@code _sd_alg} and {@code ...} markers are removed. */
    public record Verified(Jose.Jws jws, Map<String, Object> claims, Presentation presentation) {}

    public static Verified verifyIssuerPart(Presentation p, java.security.PublicKey issuerKey) throws Jose.JoseException {
        Jose.Jws jws = Jose.parseAndVerify(p.jwt(), issuerKey);
        Object alg = jws.payload().get("_sd_alg");
        if (alg != null && !"sha-256".equals(alg)) throw new Jose.JoseException("unsupported _sd_alg");

        Map<String, Object[]> byDigest = new LinkedHashMap<>();
        for (String d : p.disclosures()) {
            String digest = Signing.sha256B64url(d);
            Object parsed;
            try {
                parsed = Json.parse(Signing.b64urlDecode(d));
            } catch (RuntimeException e) {
                throw new Jose.JoseException("malformed disclosure");
            }
            if (!(parsed instanceof List<?> l) || (l.size() != 2 && l.size() != 3) || !(l.get(0) instanceof String)) {
                throw new Jose.JoseException("malformed disclosure");
            }
            if (byDigest.put(digest, new Object[] {l, Boolean.FALSE}) != null) throw new Jose.JoseException("duplicate disclosure");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        substituteObject(jws.payload(), out, byDigest, 0);
        for (Object[] e : byDigest.values()) {
            if (e[1] == Boolean.FALSE) throw new Jose.JoseException("disclosure is not referenced by any digest");
        }
        return new Verified(jws, out, p);
    }

    @SuppressWarnings("unchecked")
    private static void substituteObject(Map<String, Object> in, Map<String, Object> out, Map<String, Object[]> ds, int depth)
            throws Jose.JoseException {
        if (depth > 16) throw new Jose.JoseException("too deeply nested");
        for (Map.Entry<String, Object> e : in.entrySet()) {
            if (e.getKey().equals("_sd") || e.getKey().equals("_sd_alg")) continue;
            out.put(e.getKey(), substituteValue(e.getValue(), ds, depth));
        }
        Object sd = in.get("_sd");
        if (sd == null) return;
        if (!(sd instanceof List<?> digests)) throw new Jose.JoseException("_sd must be an array");
        Set<String> seen = new HashSet<>();
        for (Object o : digests) {
            if (!(o instanceof String digest) || !seen.add(digest)) throw new Jose.JoseException("_sd entries must be unique strings");
            Object[] hit = ds.get(digest);
            if (hit == null) continue; // decoy digest or an undisclosed claim: fine
            if (hit[1] == Boolean.TRUE) throw new Jose.JoseException("digest referenced more than once");
            hit[1] = Boolean.TRUE;
            List<Object> l = (List<Object>) hit[0];
            if (l.size() != 3 || !(l.get(1) instanceof String name)) throw new Jose.JoseException("array disclosure used as property");
            if (name.equals("_sd") || name.equals("...") || name.equals("_sd_alg")) throw new Jose.JoseException("reserved claim name");
            if (out.containsKey(name) || in.containsKey(name)) throw new Jose.JoseException("disclosed claim collides with a plain claim");
            out.put(name, substituteValue(l.get(2), ds, depth));
        }
    }

    @SuppressWarnings("unchecked")
    private static Object substituteValue(Object v, Map<String, Object[]> ds, int depth) throws Jose.JoseException {
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            substituteObject((Map<String, Object>) m, out, ds, depth + 1);
            return out;
        }
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            for (Object el : l) {
                if (el instanceof Map<?, ?> em && em.size() == 1 && em.containsKey("...")) {
                    Object[] hit = ds.get(String.valueOf(em.get("...")));
                    if (hit == null) continue; // undisclosed element is simply absent
                    if (hit[1] == Boolean.TRUE) throw new Jose.JoseException("digest referenced more than once");
                    hit[1] = Boolean.TRUE;
                    List<Object> dl = (List<Object>) hit[0];
                    if (dl.size() != 2) throw new Jose.JoseException("property disclosure used as array element");
                    out.add(substituteValue(dl.get(1), ds, depth + 1));
                } else {
                    out.add(substituteValue(el, ds, depth + 1));
                }
            }
            return out;
        }
        return v;
    }

    // ------------------------------------------------------------------ key binding

    public static String keyBindingJwt(PrivateKey holderKey, String serializedWithoutKb, String aud, String nonce, long iat) {
        return keyBindingJwt(holderKey, serializedWithoutKb, aud, nonce, iat, Map.of());
    }

    /** Key-binding JWT with extra signed claims: this is how a closed mandate is bound to its open mandate. */
    public static String keyBindingJwt(PrivateKey holderKey, String serializedWithoutKb, String aud, String nonce, long iat,
                                       Map<String, Object> extra) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iat", iat);
        payload.put("aud", aud);
        payload.put("nonce", nonce);
        payload.put("sd_hash", Signing.sha256B64url(serializedWithoutKb));
        extra.forEach(payload::putIfAbsent);
        return Jose.sign(Map.of("typ", "kb+jwt"), payload, holderKey);
    }
}
