package dev.credence.server.platform;

import dev.credence.protocol.sign.Signing;

/** Prefixed random identifiers (128 bits, base64url). The prefix makes a leaked id self-describing in logs and support tickets. */
public final class Ids {
    private Ids() {}

    public static String checkoutSession() { return "cs_" + Signing.randomB64url(16); }
    public static String order() { return "ord_" + Signing.randomB64url(16); }
    public static String vaultToken() { return "vt_" + Signing.randomB64url(24); }
    public static String event() { return "evt_" + Signing.randomB64url(16); }
    public static String request() { return "req_" + Signing.randomB64url(12); }
    public static String payment() { return "pay_" + Signing.randomB64url(16); }
    public static String apiKey(String env, String kind) { return "ck_" + env + "_" + kind + "_" + Signing.randomB64url(24); }
}
