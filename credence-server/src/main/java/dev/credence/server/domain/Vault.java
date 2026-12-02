package dev.credence.server.domain;

import dev.credence.protocol.acp.CardNumbers;
import dev.credence.protocol.acp.DelegatedPayment;
import dev.credence.protocol.error.ApiException;
import dev.credence.protocol.sign.Signing;
import dev.credence.server.platform.Ids;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The delegated-payment vault: exchanges a card (or network token) plus an allowance for an opaque, single-purpose
 * {@code vt_} token.
 *
 * <ul>
 *   <li>The PAN and cryptogram are sealed with AES-256-GCM, with the token id as AAD so a ciphertext cannot be moved to another entry.</li>
 *   <li>The CVC is validated and then dropped: it is never stored, as card-network rules require.</li>
 *   <li>A token is bound to the identity that created it, one checkout session, one merchant, one currency and a ceiling amount.</li>
 *   <li>It is spent on first successful use and revoked after repeated failed attempts (card-testing defence).</li>
 * </ul>
 * Production would back this by an HSM/KMS-wrapped store; this class demonstrates the contract, not PCI scope reduction.
 */
public final class Vault {
    static final int MAX_FAILED_ATTEMPTS = 3;
    static final Duration MAX_ALLOWANCE_LIFETIME = Duration.ofHours(24);

    public static final class Entry {
        final String id;
        final String ownerIdentity;
        final byte[] sealedPan;
        final byte[] sealedCryptogram;
        final String expMonth, expYear, cardNumberType, brand, last4;
        public final DelegatedPayment.Allowance allowance;
        public final List<DelegatedPayment.RiskSignal> riskSignals;
        final Instant created;
        int failedAttempts;
        boolean spent;
        boolean revoked;

        Entry(String id, String owner, byte[] pan, byte[] cryptogram, DelegatedPayment.PaymentMethod m, String brand, String last4,
              DelegatedPayment.Allowance a, List<DelegatedPayment.RiskSignal> signals, Instant created) {
            this.id = id; this.ownerIdentity = owner; this.sealedPan = pan; this.sealedCryptogram = cryptogram;
            this.expMonth = m.expMonth(); this.expYear = m.expYear(); this.cardNumberType = m.cardNumberType();
            this.brand = brand; this.last4 = last4; this.allowance = a; this.riskSignals = signals; this.created = created;
        }

        public String last4() { return last4; }
        public String brand() { return brand; }
        public String id() { return id; }
    }

    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final SecretKeySpec key;
    private final Clock clock;
    private final SecureRandom rnd = new SecureRandom();

    public Vault(byte[] keyMaterial, Clock clock) {
        this.key = new SecretKeySpec(Signing.sha256(keyMaterial), "AES");
        this.clock = clock;
    }

    public DelegatedPayment.Response store(String identityId, DelegatedPayment.Request r) {
        Instant now = clock.instant();
        DelegatedPayment.PaymentMethod m = r.paymentMethod();
        if (!CardNumbers.luhnValid(m.number())) throw ApiException.invalid("invalid_card", "card number failed validation", "$.payment_method.number");
        if (m.expMonth() != null && m.expYear() != null) {
            java.time.YearMonth exp = java.time.YearMonth.of(Integer.parseInt(m.expYear()), Integer.parseInt(m.expMonth()));
            if (exp.isBefore(java.time.YearMonth.from(now.atZone(java.time.ZoneOffset.UTC)))) {
                throw ApiException.invalid("invalid_card", "card has expired", "$.payment_method.exp_year");
            }
        }
        if (m.cardNumberType().equals("network_token") && m.cryptogram() == null) {
            throw ApiException.invalid("invalid_card", "network tokens require a cryptogram", "$.payment_method.cryptogram");
        }
        String last4 = CardNumbers.last4(m.number());
        if (m.displayLast4() != null && !m.displayLast4().equals(last4)) {
            throw ApiException.invalid("invalid_card", "display_last4 does not match the card", "$.payment_method.display_last4");
        }
        DelegatedPayment.Allowance a = r.allowance();
        if (!a.expiresAt().isAfter(now)) throw ApiException.invalid("invalid_allowance", "allowance already expired", "$.allowance.expires_at");
        if (a.expiresAt().isAfter(now.plus(MAX_ALLOWANCE_LIFETIME))) {
            throw ApiException.invalid("invalid_allowance", "allowance may not outlive 24 hours", "$.allowance.expires_at");
        }
        for (DelegatedPayment.RiskSignal s : r.riskSignals()) {
            if (s.action().equals("blocked")) throw ApiException.forbidden("risk_blocked", "a risk signal blocked this credential");
        }
        String id = Ids.vaultToken();
        byte[] pan = seal(id, m.number().getBytes(StandardCharsets.US_ASCII));
        byte[] cg = m.cryptogram() == null ? null : seal(id, m.cryptogram().getBytes(StandardCharsets.UTF_8));
        entries.put(id, new Entry(id, identityId, pan, cg, m, CardNumbers.brand(m.number()), last4, a, r.riskSignals(), now));
        return new DelegatedPayment.Response(id, now, r.metadata());
    }

    /** Looks up a token on behalf of an identity. Another identity's token is indistinguishable from a missing one. */
    public Optional<Entry> find(String token, String identityId) {
        Entry e = entries.get(token);
        return e != null && e.ownerIdentity.equals(identityId) ? Optional.of(e) : Optional.empty();
    }

    /**
     * Ownerless lookup for payment schemes (MPP) where the payer presents only the token. Safe because the allowance binds the
     * token to one challenge/session, one merchant and a ceiling; possession of the bearer token is the authorization.
     */
    public Optional<Entry> findAny(String token) { return Optional.ofNullable(entries.get(token)); }

    /** Why a token cannot be used for this charge, or null if it can. */
    public String usabilityProblem(Entry e, String sessionId, String merchantId, String currency, long amount) {
        synchronized (e) {
            if (e.revoked) return "token revoked after repeated failures";
            if (e.spent) return "token already used";
            if (!e.allowance.expiresAt().isAfter(clock.instant())) return "allowance expired";
            if (!e.allowance.checkoutSessionId().equals(sessionId)) return "token was issued for a different checkout session";
            if (!e.allowance.merchantId().equals(merchantId)) return "token was issued for a different merchant";
            if (!e.allowance.currency().equals(currency)) return "currency differs from the allowance";
            if (amount > e.allowance.maxAmount()) return "total exceeds the allowance";
            return null;
        }
    }

    public Gateway.Card unseal(Entry e) {
        String pan = new String(open(e.id, e.sealedPan), StandardCharsets.US_ASCII);
        String cg = e.sealedCryptogram == null ? null : new String(open(e.id, e.sealedCryptogram), StandardCharsets.UTF_8);
        return new Gateway.Card(pan, e.expMonth, e.expYear, e.cardNumberType, cg);
    }

    public void markSpent(Entry e) { synchronized (e) { e.spent = true; } }

    /** Counts a definitive decline; revokes at the limit. Returns true if the token is now revoked. */
    public boolean recordFailure(Entry e) {
        synchronized (e) {
            if (++e.failedAttempts >= MAX_FAILED_ATTEMPTS) e.revoked = true;
            return e.revoked;
        }
    }

    // ------------------------------------------------------------------ AES-GCM

    private byte[] seal(String aad, byte[] plain) {
        try {
            byte[] iv = new byte[12];
            rnd.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] ct = c.doFinal(plain);
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("seal failed", e);
        }
    }

    private byte[] open(String aad, byte[] sealed) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, sealed, 0, 12));
            c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            return c.doFinal(sealed, 12, sealed.length - 12);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("vault entry failed authentication", e);
        }
    }

    /** Test hook: raw sealed bytes, to assert the PAN is not present in cleartext. */
    public byte[] sealedPanForTest(String token) { return entries.get(token).sealedPan; }
}
