package dev.credence.protocol;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.credence.protocol.json.Json;
import dev.credence.protocol.json.JsonParseException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Test;

class JsonTest {

    @Test
    void parsesScalarsAndStructures() {
        assertEquals(Map.of("a", 1L), Json.parse("{\"a\":1}"));
        assertEquals(List.of(1L, 2L, 3L), Json.parse(" [1, 2,\n3] "));
        assertEquals("héllo \u2028 \uD83D\uDE00", Json.parse("\"h\\u00e9llo \\u2028 \\ud83d\\ude00\""));
        assertEquals(Boolean.TRUE, Json.parse("true"));
        assertEquals(null, Json.parse("null"));
        assertEquals(-5L, Json.parse("-5"));
        assertEquals(0L, Json.parse("-0"));
    }

    @Test
    void integersAreLongsAndEverythingElseIsBigDecimal() {
        assertEquals(Long.class, Json.parse("12").getClass());
        assertEquals(new BigDecimal("0.30"), Json.parse("0.30"));
        assertEquals(new BigDecimal("1E+3"), Json.parse("1e3"));
        // A money amount written as 0.30 must never be mistaken for an integer.
        assertTrue(Json.parse("100.0") instanceof BigDecimal);
    }

    @Test
    void rejectsMalformedDocuments() {
        String[] bad = {
            "", "   ", "{", "}", "[", "]", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "[1,]", "[,1]", "{,}", "{'a':1}", "{a:1}",
            "[1 2]", "{\"a\":1 \"b\":2}", "tru", "nul", "True", "NaN", "Infinity", "-Infinity", "+1", "01", "-01", "1.", ".5",
            "1e", "1e+", "--1", "0x10", "\"abc", "\"a\nb\"", "\"a\tb\"", "\"\\x\"", "\"\\u12\"", "\"\\u12G4\"", "\"\\ud800\"",
            "\"\\udc00\"", "\"\\ud800\\u0041\"", "[1] [2]", "{} x", "// c\n{}", "/* c */ {}", "\uFEFF{}",
            "9223372036854775808", "-9223372036854775809", "1e999999", "[\"a\" \"b\"]", "{\"a\":1}}", "\"\\ud83d\"",
        };
        for (String s : bad) {
            assertThrows(JsonParseException.class, () -> Json.parse(s), "should reject: " + s.replace("\n", "\\n"));
        }
    }

    @Test
    void rejectsDuplicateKeysAtAnyDepth() {
        assertThrows(JsonParseException.class, () -> Json.parse("{\"a\":1,\"a\":2}"));
        assertThrows(JsonParseException.class, () -> Json.parse("{\"o\":{\"x\":1,\"x\":1}}"));
        assertThrows(JsonParseException.class, () -> Json.parse("[{\"k\":1,\"k\":null}]"));
        // Different escapes of the same key are still the same key.
        assertThrows(JsonParseException.class, () -> Json.parse("{\"a\":1,\"\\u0061\":2}"));
    }

    @Test
    void enforcesNestingLimit() {
        String deep = "[".repeat(100) + "]".repeat(100);
        assertThrows(JsonParseException.class, () -> Json.parse(deep));
        String ok = "[".repeat(60) + "]".repeat(60);
        assertTrue(Json.parse(ok) instanceof List<?>);
        // 100k unclosed brackets must fail fast on the depth limit, not blow the stack.
        assertThrows(JsonParseException.class, () -> Json.parse("[".repeat(100_000)));
    }

    @Test
    void rejectsMalformedUtf8() {
        assertThrows(JsonParseException.class, () -> Json.parse(new byte[] {'"', (byte) 0xC3, (byte) 0x28, '"'}));
        assertThrows(JsonParseException.class, () -> Json.parse(new byte[] {'"', (byte) 0xFF, '"'}));
        assertEquals("é", Json.parse("\"é\"".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void canonicalFormSortsKeysByUtf16CodeUnitsLikeRfc8785() {
        // RFC 8785 section 3.2.3 example.
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("\u20ac", "Euro Sign");
        m.put("\r", "Carriage Return");
        m.put("\ufb33", "Hebrew Letter Dalet With Dagesh");
        m.put("1", "One");
        m.put("\ud83d\ude00", "Emoji: Grinning Face");
        m.put("\u0080", "Control");
        m.put("\u00f6", "Latin Small Letter O With Diaeresis");
        @SuppressWarnings("unchecked")
        Map<String, Object> back = (Map<String, Object>) Json.parse(Json.canonical(m));
        assertEquals(
                List.of("\r", "1", "\u0080", "\u00f6", "\u20ac", "\ud83d\ude00", "\ufb33"), new ArrayList<>(back.keySet()));
    }

    @Test
    void canonicalFormIsInsensitiveToInsertionOrderAndWhitespace() {
        Object a = Json.parse("{ \"b\": [1, {\"z\":1,\"a\":2}],  \"a\": \"x\" }");
        Object b = Json.parse("{\"a\":\"x\",\"b\":[1,{\"a\":2,\"z\":1}]}");
        assertEquals(Json.canonical(a), Json.canonical(b));
        assertEquals("{\"a\":\"x\",\"b\":[1,{\"a\":2,\"z\":1}]}", Json.canonical(a));
    }

    @Test
    void canonicalFormRejectsFloatsAndEscapesMinimally() {
        assertThrows(IllegalArgumentException.class, () -> Json.canonical(Map.of("a", 1.5)));
        assertThrows(IllegalArgumentException.class, () -> Json.canonical(Map.of("a", new BigDecimal("0.30"))));
        assertEquals("{\"a\":100}", Json.canonical(Map.of("a", new BigDecimal("100.00"))));
        assertEquals("\"a\\u001fb\\\"\\\\\\n\"", Json.canonical("a\u001fb\"\\\n"));
        assertEquals("\"é😀\"", Json.canonical("é😀"));
    }

    @Test
    void writerRefusesValuesThatAreNotJson() {
        assertThrows(IllegalArgumentException.class, () -> Json.write(Double.NaN));
        assertThrows(IllegalArgumentException.class, () -> Json.write("\ud800"));
        assertThrows(IllegalArgumentException.class, () -> Json.write(new Object()));
        assertThrows(IllegalArgumentException.class, () -> Json.write(Map.of(1, 2)));
    }

    @Test
    void randomDocumentsRoundTrip() {
        Random rnd = new Random(20260101);
        for (int i = 0; i < 2000; i++) {
            Object doc = randomValue(rnd, 0);
            String text = Json.write(doc);
            Object back = Json.parse(text);
            assertEquals(doc, back, "round trip failed for " + text);
            assertEquals(Json.canonical(stripFractions(doc)), Json.canonical(stripFractions(back)));
        }
    }

    private static final String POOL = "abc XYZ\"\\/\b\f\n\r\t\u0001\u001f\u007f\u0080é€\u2028\u2029\ud83d\ude00";

    private static String randomString(Random r) {
        StringBuilder sb = new StringBuilder();
        int n = r.nextInt(8);
        for (int i = 0; i < n; i++) {
            int idx = r.nextInt(POOL.length());
            char c = POOL.charAt(idx);
            if (Character.isHighSurrogate(c)) sb.append(c).append(POOL.charAt(idx + 1));
            else if (!Character.isLowSurrogate(c)) sb.append(c);
        }
        return sb.toString();
    }

    private static Object randomValue(Random r, int depth) {
        int kind = r.nextInt(depth > 3 ? 5 : 7);
        return switch (kind) {
            case 0 -> null;
            case 1 -> r.nextBoolean();
            case 2 -> r.nextLong();
            case 3 -> BigDecimal.valueOf(r.nextInt(1_000_000), 1 + r.nextInt(6));
            case 4 -> randomString(r);
            case 5 -> {
                List<Object> l = new ArrayList<>();
                for (int i = r.nextInt(4); i > 0; i--) l.add(randomValue(r, depth + 1));
                yield l;
            }
            default -> {
                Map<String, Object> m = new LinkedHashMap<>();
                for (int i = r.nextInt(4); i > 0; i--) m.put(randomString(r), randomValue(r, depth + 1));
                yield m;
            }
        };
    }

    /** Replace BigDecimal with a long so canonical() (integers only) can be applied to random documents. */
    private static Object stripFractions(Object v) {
        if (v instanceof BigDecimal b) return b.longValue();
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            for (Object e : l) out.add(stripFractions(e));
            return out;
        }
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) out.put((String) e.getKey(), stripFractions(e.getValue()));
            return out;
        }
        return v;
    }
}
