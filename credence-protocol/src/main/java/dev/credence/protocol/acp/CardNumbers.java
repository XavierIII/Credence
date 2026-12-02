package dev.credence.protocol.acp;

/** Card number helpers: Luhn check and brand detection by BIN range. No card data is retained here. */
public final class CardNumbers {
    private CardNumbers() {}

    public static boolean allDigits(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    /** Luhn mod-10 over a digits-only string of 12 to 19 digits. */
    public static boolean luhnValid(String digits) {
        if (!allDigits(digits) || digits.length() < 12 || digits.length() > 19) return false;
        int sum = 0;
        boolean dbl = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }

    public static String brand(String digits) {
        if (digits.length() < 6) return "unknown";
        int p2 = Integer.parseInt(digits.substring(0, 2));
        int p4 = Integer.parseInt(digits.substring(0, 4));
        if (digits.startsWith("4")) return "visa";
        if ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) return "mastercard";
        if (p2 == 34 || p2 == 37) return "amex";
        if (digits.startsWith("6011") || p2 == 65 || (p4 >= 6440 && p4 <= 6499)) return "discover";
        return "unknown";
    }

    public static String last4(String digits) {
        return digits.substring(digits.length() - 4);
    }
}
