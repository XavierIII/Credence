package dev.credence.server.platform;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/** Consecutive-failure breaker: CLOSED -> OPEN after N failures, -> HALF_OPEN after a cool-down, one probe decides. */
public final class CircuitBreaker {
    public enum State { CLOSED, OPEN, HALF_OPEN }

    private final int threshold;
    private final Duration openFor;
    private final Clock clock;
    private State state = State.CLOSED;
    private int failures;
    private Instant openedAt;
    private boolean probeInFlight;

    public CircuitBreaker(int threshold, Duration openFor, Clock clock) {
        this.threshold = threshold;
        this.openFor = openFor;
        this.clock = clock;
    }

    /** True if a call may proceed. In HALF_OPEN exactly one caller gets true until it reports back. */
    public synchronized boolean allow() {
        if (state == State.OPEN) {
            if (clock.instant().isBefore(openedAt.plus(openFor))) return false;
            state = State.HALF_OPEN;
            probeInFlight = false;
        }
        if (state == State.HALF_OPEN) {
            if (probeInFlight) return false;
            probeInFlight = true;
        }
        return true;
    }

    public synchronized void success() {
        failures = 0;
        probeInFlight = false;
        state = State.CLOSED;
    }

    public synchronized void failure() {
        probeInFlight = false;
        if (state == State.HALF_OPEN || ++failures >= threshold) {
            state = State.OPEN;
            openedAt = clock.instant();
            failures = 0;
        }
    }

    public synchronized State state() { return state; }
}
