package dev.credence.protocol.json;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small, strict JSON codec.
 *
 * <p>Strictness is a security property here, not pedantry. Payment payloads are signed, hashed and
 * compared by different components; if two parsers disagree about what a document means, an
 * attacker can slip content past one of them. So this parser rejects everything RFC 8259 does not
 * clearly allow, and several things it merely tolerates:
 *
 * <ul>
 *   <li>duplicate object keys (a classic parser-differential attack),
 *   <li>unpaired surrogates, control characters in strings, malformed UTF-8, a leading BOM,
 *   <li>trailing content, trailing commas, comments, NaN/Infinity, leading zeros, a leading '+',
 *   <li>integers outside the signed 64-bit range (money is minor units, never floats),
 *   <li>nesting deeper than a configurable limit (stack-exhaustion DoS).
 * </ul>
 *
 * <p>Values parse to {@code Map} (insertion ordered), {@code List}, {@code String}, {@code Long},
 * {@code BigDecimal} (any number with a fraction or exponent), {@code Boolean} or {@code null}.
 *
 * <p>{@link #canonical(Object)} implements the subset of RFC 8785 (JCS) that protocol payloads
 * need: lexicographic key order by UTF-16 code unit, no insignificant whitespace, minimal string
 * escaping, integers only. It is what gets signed and hashed.
 */
public final class Json {
    public static final int DEFAULT_MAX_DEPTH = 64;

    private Json() {}

    public static Object parse(String text) {
        return parse(text, DEFAULT_MAX_DEPTH);
    }

    public static Object parse(String text, int maxDepth) {
        return new Parser(text, maxDepth).document();
    }

    public static Object parse(byte[] utf8) {
        try {
            String s = StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(utf8))
                    .toString();
            return parse(s, DEFAULT_MAX_DEPTH);
        } catch (CharacterCodingException e) {
            throw new JsonParseException("malformed UTF-8", 0);
        }
    }

    /** Compact serialisation preserving map insertion order. */
    public static String write(Object value) {
        StringBuilder sb = new StringBuilder();
        write(sb, value, false);
        return sb.toString();
    }

    /** Canonical (JCS subset) serialisation: sorted keys, integers only. Deterministic across JVMs. */
    public static String canonical(Object value) {
        StringBuilder sb = new StringBuilder();
        write(sb, value, true);
        return sb.toString();
    }

    // ---------------------------------------------------------------- writer

    private static void write(StringBuilder sb, Object v, boolean canonical) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof String s) {
            writeString(sb, s);
        } else if (v instanceof Boolean b) {
            sb.append(b ? "true" : "false");
        } else if (v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte) {
            sb.append(((Number) v).longValue());
        } else if (v instanceof BigInteger bi) {
            sb.append(bi);
        } else if (v instanceof BigDecimal bd) {
            if (canonical) {
                try {
                    sb.append(bd.toBigIntegerExact());
                } catch (ArithmeticException e) {
                    throw new IllegalArgumentException("canonical JSON allows integers only: " + bd);
                }
            } else {
                sb.append(bd.toPlainString());
            }
        } else if (v instanceof Double || v instanceof Float) {
            double d = ((Number) v).doubleValue();
            if (!Double.isFinite(d)) throw new IllegalArgumentException("NaN/Infinity is not JSON");
            if (canonical) throw new IllegalArgumentException("canonical JSON allows integers only: " + d);
            sb.append(BigDecimal.valueOf(d).toPlainString());
        } else if (v instanceof Map<?, ?> m) {
            List<String> keys = new ArrayList<>(m.size());
            for (Object k : m.keySet()) {
                if (!(k instanceof String ks)) throw new IllegalArgumentException("JSON object keys must be strings");
                keys.add(ks);
            }
            if (canonical) keys.sort(String::compareTo); // UTF-16 code unit order, as RFC 8785 requires
            sb.append('{');
            boolean first = true;
            for (String k : keys) {
                if (!first) sb.append(',');
                first = false;
                writeString(sb, k);
                sb.append(':');
                write(sb, m.get(k), canonical);
            }
            sb.append('}');
        } else if (v instanceof Collection<?> c) {
            sb.append('[');
            boolean first = true;
            for (Object e : c) {
                if (!first) sb.append(',');
                first = false;
                write(sb, e, canonical);
            }
            sb.append(']');
        } else {
            throw new IllegalArgumentException("unsupported JSON value type: " + v.getClass().getName());
        }
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else if (Character.isHighSurrogate(c)
                            && i + 1 < s.length()
                            && Character.isLowSurrogate(s.charAt(i + 1))) {
                        sb.append(c).append(s.charAt(++i));
                    } else if (Character.isSurrogate(c)) {
                        throw new IllegalArgumentException("unpaired surrogate cannot be encoded as JSON");
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    // ---------------------------------------------------------------- parser

    private static final class Parser {
        private final String s;
        private final int maxDepth;
        private int i;

        Parser(String s, int maxDepth) {
            this.s = s;
            this.maxDepth = maxDepth;
        }

        Object document() {
            skipWs();
            if (i >= s.length()) throw fail("empty document");
            Object v = value(0);
            skipWs();
            if (i != s.length()) throw fail("unexpected trailing content");
            return v;
        }

        private JsonParseException fail(String msg) {
            return new JsonParseException(msg, i);
        }

        private void skipWs() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++;
                else break;
            }
        }

        private boolean at(char c) {
            return i < s.length() && s.charAt(i) == c;
        }

        private Object value(int depth) {
            if (depth > maxDepth) throw fail("nesting deeper than " + maxDepth);
            if (i >= s.length()) throw fail("unexpected end of input");
            char c = s.charAt(i);
            return switch (c) {
                case '{' -> object(depth);
                case '[' -> array(depth);
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) yield number();
                    throw fail("unexpected character '" + c + "'");
                }
            };
        }

        private Object literal(String word, Object result) {
            if (!s.startsWith(word, i)) throw fail("invalid literal");
            i += word.length();
            return result;
        }

        private Map<String, Object> object(int depth) {
            i++; // {
            Map<String, Object> m = new LinkedHashMap<>();
            skipWs();
            if (at('}')) {
                i++;
                return m;
            }
            while (true) {
                skipWs();
                if (!at('"')) throw fail("expected string key");
                int keyPos = i;
                String k = string();
                skipWs();
                if (!at(':')) throw fail("expected ':'");
                i++;
                skipWs();
                Object v = value(depth + 1);
                if (m.containsKey(k)) throw new JsonParseException("duplicate key \"" + k + "\"", keyPos);
                m.put(k, v);
                skipWs();
                if (at(',')) {
                    i++;
                    continue;
                }
                if (at('}')) {
                    i++;
                    return m;
                }
                throw fail("expected ',' or '}'");
            }
        }

        private List<Object> array(int depth) {
            i++; // [
            List<Object> l = new ArrayList<>();
            skipWs();
            if (at(']')) {
                i++;
                return l;
            }
            while (true) {
                skipWs();
                l.add(value(depth + 1));
                skipWs();
                if (at(',')) {
                    i++;
                    continue;
                }
                if (at(']')) {
                    i++;
                    return l;
                }
                throw fail("expected ',' or ']'");
            }
        }

        private String string() {
            i++; // opening quote
            StringBuilder sb = null;
            int start = i;
            while (true) {
                if (i >= s.length()) throw fail("unterminated string");
                char c = s.charAt(i);
                if (c == '"') {
                    String r = sb == null ? s.substring(start, i) : sb.append(s, start, i).toString();
                    i++;
                    return r;
                }
                if (c < 0x20) throw fail("control character in string");
                if (c == '\\') {
                    if (sb == null) sb = new StringBuilder();
                    sb.append(s, start, i);
                    i++;
                    if (i >= s.length()) throw fail("unterminated escape");
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> sb.append(unicodeEscape());
                        default -> throw fail("invalid escape '\\" + e + "'");
                    }
                    start = i;
                    continue;
                }
                if (Character.isSurrogate(c)) {
                    if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                        i += 2;
                        continue;
                    }
                    throw fail("unpaired surrogate");
                }
                i++;
            }
        }

        private String unicodeEscape() {
            int cp = hex4();
            if (Character.isHighSurrogate((char) cp)) {
                if (i + 1 < s.length() && s.charAt(i) == '\\' && s.charAt(i + 1) == 'u') {
                    i += 2;
                    int lo = hex4();
                    if (!Character.isLowSurrogate((char) lo)) throw fail("invalid surrogate pair");
                    return new String(new char[] {(char) cp, (char) lo});
                }
                throw fail("unpaired surrogate escape");
            }
            if (Character.isLowSurrogate((char) cp)) throw fail("unpaired surrogate escape");
            return String.valueOf((char) cp);
        }

        private int hex4() {
            if (i + 4 > s.length()) throw fail("truncated \\u escape");
            int v = 0;
            for (int k = 0; k < 4; k++) {
                char h = s.charAt(i + k);
                int d;
                if (h >= '0' && h <= '9') d = h - '0';
                else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
                else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
                else throw fail("invalid \\u escape");
                v = v * 16 + d;
            }
            i += 4;
            return v;
        }

        private boolean digitAt() {
            return i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9';
        }

        private Object number() {
            int start = i;
            if (at('-')) i++;
            if (at('0')) {
                i++;
            } else if (i < s.length() && s.charAt(i) >= '1' && s.charAt(i) <= '9') {
                while (digitAt()) i++;
            } else {
                throw fail("invalid number");
            }
            boolean integral = true;
            if (at('.')) {
                integral = false;
                i++;
                if (!digitAt()) throw fail("digits required after decimal point");
                while (digitAt()) i++;
            }
            if (at('e') || at('E')) {
                integral = false;
                i++;
                if (at('+') || at('-')) i++;
                if (!digitAt()) throw fail("digits required in exponent");
                while (digitAt()) i++;
            }
            String t = s.substring(start, i);
            if (integral) {
                try {
                    return Long.parseLong(t);
                } catch (NumberFormatException e) {
                    throw new JsonParseException("integer outside the 64-bit range", start);
                }
            }
            BigDecimal bd;
            try {
                bd = new BigDecimal(t);
            } catch (NumberFormatException e) {
                throw new JsonParseException("invalid number", start);
            }
            if (Math.abs((long) bd.scale()) > 400 || bd.precision() > 400) {
                throw new JsonParseException("number magnitude not supported", start);
            }
            return bd;
        }
    }
}
