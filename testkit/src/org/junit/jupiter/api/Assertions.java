package org.junit.jupiter.api;

import java.util.Arrays;
import java.util.Objects;
import org.junit.jupiter.api.function.Executable;

/** Source-compatible subset of JUnit 5's {@code Assertions}. */
public final class Assertions {
    private Assertions() {}

    private static String fmt(String message, String detail) {
        return message == null ? detail : message + " ==> " + detail;
    }

    public static void fail(String message) { throw new AssertionError(message); }

    public static void assertTrue(boolean cond) { assertTrue(cond, null); }
    public static void assertTrue(boolean cond, String message) {
        if (!cond) throw new AssertionError(fmt(message, "expected: <true> but was: <false>"));
    }
    public static void assertFalse(boolean cond) { assertFalse(cond, null); }
    public static void assertFalse(boolean cond, String message) {
        if (cond) throw new AssertionError(fmt(message, "expected: <false> but was: <true>"));
    }

    public static void assertEquals(Object expected, Object actual) { assertEquals(expected, actual, (String) null); }
    public static void assertEquals(Object expected, Object actual, String message) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(fmt(message, "expected: <" + expected + "> but was: <" + actual + ">"));
        }
    }
    public static void assertEquals(long expected, long actual) { assertEquals(expected, actual, (String) null); }
    public static void assertEquals(long expected, long actual, String message) {
        if (expected != actual) {
            throw new AssertionError(fmt(message, "expected: <" + expected + "> but was: <" + actual + ">"));
        }
    }
    public static void assertEquals(double expected, double actual, double delta) {
        if (!(Math.abs(expected - actual) <= delta)) {
            throw new AssertionError("expected: <" + expected + "> but was: <" + actual + "> (delta " + delta + ")");
        }
    }
    public static void assertNotEquals(Object unexpected, Object actual) {
        if (Objects.equals(unexpected, actual)) throw new AssertionError("expected values to differ but both were: <" + actual + ">");
    }
    public static void assertNull(Object actual) {
        if (actual != null) throw new AssertionError("expected: <null> but was: <" + actual + ">");
    }
    public static void assertNotNull(Object actual) { assertNotNull(actual, null); }
    public static void assertNotNull(Object actual, String message) {
        if (actual == null) throw new AssertionError(fmt(message, "expected: not <null>"));
    }
    public static void assertSame(Object expected, Object actual) {
        if (expected != actual) throw new AssertionError("expected same instance: <" + expected + "> but was: <" + actual + ">");
    }
    public static void assertArrayEquals(byte[] expected, byte[] actual) {
        if (!Arrays.equals(expected, actual)) throw new AssertionError("byte arrays differ");
    }

    public static <T extends Throwable> T assertThrows(Class<T> type, Executable body) {
        return assertThrows(type, body, null);
    }

    public static <T extends Throwable> T assertThrows(Class<T> type, Executable body, String message) {
        try {
            body.execute();
        } catch (Throwable t) {
            if (type.isInstance(t)) return type.cast(t);
            throw new AssertionError(fmt(message, "expected " + type.getName() + " but got " + t), t);
        }
        throw new AssertionError(fmt(message, "expected " + type.getName() + " but nothing was thrown"));
    }
    public static void assertDoesNotThrow(Executable body) {
        try {
            body.execute();
        } catch (Throwable t) {
            throw new AssertionError("unexpected exception: " + t, t);
        }
    }
}
