package dev.credence.server.platform;

import dev.credence.protocol.sign.Signing;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Service configuration. In {@code production} every secret must be supplied explicitly and the service
 * refuses to start otherwise; in {@code sandbox} missing secrets are generated per process (and therefore
 * do not survive a restart, which is fine for a sandbox and wrong for anything else).
 */
public record Config(
        String environment, int port, String merchantId, String audience, byte[] vaultKey, byte[] mppSecret,
        boolean allowLoopbackWebhooks, long reviewThresholdMinor, long hardLimitMinor, int rateLimitBurst, double rateLimitPerSecond,
        long maxBodyBytes) {

    public boolean sandbox() { return environment.equals("sandbox"); }

    public static Config sandboxDefaults() { return fromEnv(Map.of()); }

    public static Config fromEnv(Map<String, String> env) {
        String environment = env.getOrDefault("CREDENCE_ENV", "sandbox");
        if (!environment.equals("sandbox") && !environment.equals("production")) {
            throw new IllegalArgumentException("CREDENCE_ENV must be sandbox or production");
        }
        boolean prod = environment.equals("production");
        byte[] vault = secret(env, "CREDENCE_VAULT_KEY", prod, 32);
        byte[] mpp = secret(env, "CREDENCE_MPP_SECRET", prod, 32);
        return new Config(
                environment, Integer.parseInt(env.getOrDefault("CREDENCE_PORT", "8080")),
                env.getOrDefault("CREDENCE_MERCHANT_ID", "m_sandbox"), env.getOrDefault("CREDENCE_AUDIENCE", "credence-merchant"),
                vault, mpp, !prod && Boolean.parseBoolean(env.getOrDefault("CREDENCE_ALLOW_LOOPBACK_WEBHOOKS", "true")),
                Long.parseLong(env.getOrDefault("CREDENCE_REVIEW_THRESHOLD", "20000")),
                Long.parseLong(env.getOrDefault("CREDENCE_HARD_LIMIT", "500000")),
                Integer.parseInt(env.getOrDefault("CREDENCE_RATE_BURST", "50")),
                Double.parseDouble(env.getOrDefault("CREDENCE_RATE_PER_SECOND", "25")), 1_048_576);
    }

    private static byte[] secret(Map<String, String> env, String name, boolean required, int minBytes) {
        String v = env.get(name);
        if (v == null || v.isBlank()) {
            if (required) throw new IllegalStateException(name + " is required in production");
            return Signing.b64urlDecode(Signing.randomB64url(minBytes));
        }
        byte[] b = v.getBytes(StandardCharsets.UTF_8);
        if (b.length < minBytes) throw new IllegalArgumentException(name + " must be at least " + minBytes + " bytes");
        return b;
    }
}
