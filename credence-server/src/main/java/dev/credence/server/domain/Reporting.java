package dev.credence.server.domain;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Downstream reporting derived purely from the evidence chain: one row per checkout plus a summary. Because it reads the
 * tamper-evident log rather than live state, a report can be reproduced and audited later. Ratios are basis points (integers):
 * no floating point near money or rates that get compared across systems.
 */
public final class Reporting {
    private Reporting() {}

    public static Map<String, Object> transactions(List<Evidence.Entry> chain) {
        Map<String, Map<String, Object>> rows = new LinkedHashMap<>();
        for (Evidence.Entry e : chain) {
            Map<String, Object> r = rows.computeIfAbsent(e.sessionId(), k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("session_id", k);
                m.put("outcome", "open");
                return m;
            });
            Map<String, Object> d = e.data();
            switch (e.type()) {
                case "session_created" -> { r.put("created_at", e.at().toString()); r.put("amount", d.get("total")); r.put("currency", d.get("currency")); }
                case "mandates_verified" -> r.put("mandates_verified", true);
                case "mandates_rejected" -> r.put("mandate_rejection", d.get("code"));
                case "risk_assessed" -> { r.put("risk_action", d.get("action")); r.put("risk_score", d.get("score")); }
                case "payment_declined" -> { r.put("outcome", "declined"); r.put("decline_code", d.get("code")); }
                case "order_created" -> { // the charged amount, not the creation-time estimate (which predates shipping)
                    r.put("outcome", d.get("status")); r.put("order_id", d.get("order_id")); r.put("amount", d.get("amount")); r.put("completed_at", e.at().toString());
                }
                case "order_reviewed" -> r.put("review", d.get("decision"));
                case "session_canceled" -> r.put("outcome", "canceled");
                default -> { }
            }
        }
        long gmv = 0, completed = 0, declined = 0, review = 0, withMandates = 0, attempts = 0;
        for (Map<String, Object> r : rows.values()) {
            Object o = r.get("outcome");
            boolean ok = "confirmed".equals(o) || "manual_review".equals(o);
            if (ok || "declined".equals(o)) attempts++;
            if (ok) {
                completed++;
                gmv += (Long) r.getOrDefault("amount", 0L);
                if (Boolean.TRUE.equals(r.get("mandates_verified"))) withMandates++;
            }
            if ("declined".equals(o)) declined++;
            if ("manual_review".equals(o)) review++;
        }
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("sessions", (long) rows.size());
        summary.put("completed", completed);
        summary.put("declined", declined);
        summary.put("in_manual_review", review);
        summary.put("gross_merchandise_value_minor", gmv);
        summary.put("approval_rate_bps", attempts == 0 ? 0L : completed * 10_000 / attempts);
        summary.put("mandate_backed_share_bps", completed == 0 ? 0L : withMandates * 10_000 / completed);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("summary", summary);
        out.put("transactions", new ArrayList<Object>(rows.values()));
        return out;
    }
}
