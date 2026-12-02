package dev.credence.examples;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class QuickstartTest {
    @Test
    void quickstartRunsEndToEndAndReportsTimeToFirstTransaction() throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        Quickstart.Result r = Quickstart.run(new PrintStream(buf, true, StandardCharsets.UTF_8));
        String text = buf.toString(StandardCharsets.UTF_8);
        assertTrue(!r.firstOrderId().isEmpty());
        assertNotEquals(r.firstOrderId(), r.mandateOrderId());
        assertTrue(r.timeToFirstTransactionMs() >= 0 && r.timeToFirstTransactionMs() < 30_000, "ttft " + r.timeToFirstTransactionMs());
        assertEquals(6, r.stepMs().size(), "steps recorded: " + r.stepMs().keySet());
        assertTrue(text.contains("time_to_first_transaction_ms="));
        assertEquals("payment_declined", r.declineCode(), "a decline must surface as a stable, machine-readable code\n" + text);
    }
}
