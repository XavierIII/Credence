package dev.credence.server.domain;

import dev.credence.protocol.sign.Signing;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A fake PSP with magic card numbers, in the tradition of every payments sandbox. It deliberately implements
 * the idempotency contract so exactly-once behaviour can be tested end to end.
 *
 * <pre>
 *   4242424242424242  approved            4000000000000002  card_declined
 *   4000000000009995  insufficient_funds  4000000000000069  expired_card
 *   4000000000003220  authentication_required (3DS)
 *   4000000000000341  first attempt times out but the charge DID succeed; a retry with the same key returns the original approval
 *   4000000000000259  every attempt times out (PSP down)
 * </pre>
 * Any other Luhn-valid number is approved. No real card network or issuer is contacted.
 */
public final class SandboxGateway implements Gateway {
    private enum St { AUTHORIZED, CAPTURED, VOIDED }

    private record Auth(String reference, long amount, St[] state) {}

    private final Map<String, Result> authByKey = new ConcurrentHashMap<>();
    private final Map<String, Auth> auths = new ConcurrentHashMap<>();
    private final Map<String, Result> opByKey = new ConcurrentHashMap<>();
    private final Set<String> timedOutOnce = new HashSet<>();
    private final AtomicInteger created = new AtomicInteger();

    /** Number of distinct authorizations actually created: the figure tests assert on for "charged exactly once". */
    public int authorizationsCreated() { return created.get(); }

    @Override
    public Result authorize(AuthRequest r) {
        String pan = r.card().number();
        if (pan.equals("4000000000000259")) return Result.unknown("sandbox: simulated PSP outage");
        Result prior = authByKey.get(r.idempotencyKey());
        if (prior != null) {
            if (pan.equals("4000000000000341")) synchronized (timedOutOnce) {
                if (timedOutOnce.add(r.idempotencyKey())) return Result.unknown("sandbox: simulated timeout after success");
            }
            return prior;
        }
        Result res = decide(r, pan);
        Result stored = authByKey.putIfAbsent(r.idempotencyKey(), res);
        if (stored != null) return stored;
        if (res.outcome() == Outcome.APPROVED) {
            created.incrementAndGet();
            auths.put(res.reference(), new Auth(res.reference(), r.amount(), new St[] {r.captureNow() ? St.CAPTURED : St.AUTHORIZED}));
        }
        if (pan.equals("4000000000000341")) {
            synchronized (timedOutOnce) { timedOutOnce.add(r.idempotencyKey()); }
            return Result.unknown("sandbox: simulated timeout after success");
        }
        return res;
    }

    private Result decide(AuthRequest r, String pan) {
        if (!dev.credence.protocol.acp.CardNumbers.luhnValid(pan)) return Result.declined("incorrect_number", "The card number is invalid.");
        return switch (pan) {
            case "4000000000000002" -> Result.declined("card_declined", "The card was declined.");
            case "4000000000009995" -> Result.declined("insufficient_funds", "The card has insufficient funds.");
            case "4000000000000069" -> Result.declined("expired_card", "The card has expired.");
            case "4000000000003220" -> Result.declined("authentication_required", "The card requires authentication.");
            default -> Result.approved("psp_" + Signing.randomB64url(12));
        };
    }

    @Override
    public Result capture(String reference, long amount, String key) {
        return opByKey.computeIfAbsent("cap:" + key, k -> {
            Auth a = auths.get(reference);
            if (a == null) return Result.declined("unknown_reference", "No such authorization.");
            synchronized (a) {
                if (a.state()[0] == St.CAPTURED) return Result.approved(reference);
                if (a.state()[0] == St.VOIDED) return Result.declined("already_voided", "Authorization was voided.");
                if (amount > a.amount()) return Result.declined("amount_too_large", "Capture exceeds authorization.");
                a.state()[0] = St.CAPTURED;
                return Result.approved(reference);
            }
        });
    }

    @Override
    public Result voidAuthorization(String reference, String key) {
        return opByKey.computeIfAbsent("void:" + key, k -> {
            Auth a = auths.get(reference);
            if (a == null) return Result.declined("unknown_reference", "No such authorization.");
            synchronized (a) {
                if (a.state()[0] == St.CAPTURED) return Result.declined("already_captured", "Authorization was captured.");
                a.state()[0] = St.VOIDED;
                return Result.approved(reference);
            }
        });
    }
}
