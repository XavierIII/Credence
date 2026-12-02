package dev.credence.server.domain;

import dev.credence.protocol.acp.DelegatedPayment;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A deterministic, explainable rules engine: additive points, fixed thresholds, every contributing rule named in the
 * decision and stored as evidence. Deliberately not a model: for authorization decisions an operator must be able to say
 * exactly why a payment was held.
 *
 * <p>Verifiable intent (a valid mandate chain) lowers risk but never bypasses the hard limit or the card-testing rule.
 */
public final class RiskEngine {
    public enum Action { ALLOW, REVIEW, DENY }

    public record Input(String agentId, long amount, boolean mandatesVerified, List<DelegatedPayment.RiskSignal> signals, int failedAttempts) {}

    public record Decision(Action action, int score, List<String> reasons) {}

    private final long reviewThreshold;
    private final long hardLimit;
    private final Map<String, Deque<Instant>> completions = new HashMap<>();

    public RiskEngine(long reviewThreshold, long hardLimit) {
        this.reviewThreshold = reviewThreshold;
        this.hardLimit = hardLimit;
    }

    public Decision assess(Input in, Instant now) {
        int score = 0;
        List<String> why = new ArrayList<>();
        for (DelegatedPayment.RiskSignal s : in.signals()) {
            if (s.action().equals("blocked")) { score += 100; why.add("signal_blocked:" + s.type()); }
            else if (s.action().equals("manual_review")) { score += 60; why.add("signal_manual_review:" + s.type()); }
            else if (s.score() >= 80) { score += 40; why.add("signal_high_score:" + s.type()); }
        }
        if (in.amount() > hardLimit) { score += 100; why.add("amount_over_hard_limit"); }
        if (in.amount() > reviewThreshold) {
            if (in.mandatesVerified()) { score += 20; why.add("large_amount_with_mandate"); }
            else { score += 60; why.add("large_amount_without_mandate"); }
        }
        if (!in.mandatesVerified() && in.amount() > 5_000) { score += 25; why.add("no_verifiable_intent"); }
        if (in.failedAttempts() >= 2) { score += 100; why.add("card_testing_pattern"); }
        if (in.agentId() != null && completionsInLastMinute(in.agentId(), now) >= 5) { score += 60; why.add("agent_velocity"); }
        Action a = score >= 100 ? Action.DENY : score >= 50 ? Action.REVIEW : Action.ALLOW;
        return new Decision(a, score, List.copyOf(why));
    }

    public synchronized void recordCompletion(String agentId, Instant now) {
        if (agentId == null) return;
        completions.computeIfAbsent(agentId, k -> new ArrayDeque<>()).addLast(now);
    }

    private synchronized int completionsInLastMinute(String agentId, Instant now) {
        Deque<Instant> d = completions.get(agentId);
        if (d == null) return 0;
        Instant cutoff = now.minus(Duration.ofMinutes(1));
        while (!d.isEmpty() && d.peekFirst().isBefore(cutoff)) d.removeFirst();
        return d.size();
    }
}
