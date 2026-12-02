package dev.credence.server.platform;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.DoubleAdder;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.DoubleSupplier;

/**
 * A small Prometheus-text-format registry: counters, gauges and fixed-bucket histograms.
 * Label cardinality is the caller's responsibility: label by route template and status class, never by raw path or id.
 */
public final class Metrics {
    private static final double[] BUCKETS = {0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10};

    private final Map<String, LongAdder> counters = new ConcurrentHashMap<>();
    private final Map<String, Hist> hists = new ConcurrentHashMap<>();
    private final Map<String, DoubleSupplier> gauges = new ConcurrentHashMap<>();
    private final Map<String, String> help = new ConcurrentHashMap<>();

    private static final class Hist {
        final LongAdder[] buckets = new LongAdder[BUCKETS.length + 1];
        final DoubleAdder sum = new DoubleAdder();
        final LongAdder count = new LongAdder();
        Hist() { for (int i = 0; i < buckets.length; i++) buckets[i] = new LongAdder(); }
    }

    public Metrics describe(String name, String text) {
        help.put(name, text);
        return this;
    }

    /** {@code inc("http_requests_total", "route", "/x", "status", "2xx")} */
    public void inc(String name, String... labels) { add(name, 1, labels); }

    public void add(String name, long n, String... labels) {
        counters.computeIfAbsent(series(name, labels), k -> new LongAdder()).add(n);
    }

    public long get(String name, String... labels) {
        LongAdder a = counters.get(series(name, labels));
        return a == null ? 0 : a.sum();
    }

    public void observe(String name, double seconds, String... labels) {
        Hist h = hists.computeIfAbsent(series(name, labels), k -> new Hist());
        int i = 0;
        while (i < BUCKETS.length && seconds > BUCKETS[i]) i++;
        h.buckets[i].increment();
        h.sum.add(seconds);
        h.count.increment();
    }

    public void gauge(String name, DoubleSupplier supplier, String... labels) { gauges.put(series(name, labels), supplier); }

    static String series(String name, String... labels) {
        if (labels.length % 2 != 0) throw new IllegalArgumentException("labels must be key/value pairs");
        if (labels.length == 0) return name;
        StringBuilder sb = new StringBuilder(name).append('{');
        for (int i = 0; i < labels.length; i += 2) {
            if (i > 0) sb.append(',');
            sb.append(labels[i]).append("=\"").append(escape(labels[i + 1])).append('"');
        }
        return sb.append('}').toString();
    }

    private static String escape(String v) {
        return v.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    private static String base(String series) {
        int i = series.indexOf('{');
        return i < 0 ? series : series.substring(0, i);
    }

    public String render() {
        StringBuilder sb = new StringBuilder();
        Map<String, List<String>> lines = new TreeMap<>();
        Map<String, String> types = new TreeMap<>();
        counters.forEach((s, v) -> { types.put(base(s), "counter"); lines.computeIfAbsent(base(s), k -> new ArrayList<>()).add(s + " " + v.sum()); });
        gauges.forEach((s, v) -> { types.put(base(s), "gauge"); lines.computeIfAbsent(base(s), k -> new ArrayList<>()).add(s + " " + fmt(v.getAsDouble())); });
        hists.forEach((s, h) -> {
            String b = base(s);
            types.put(b, "histogram");
            String lbl = s.length() > b.length() ? s.substring(b.length() + 1, s.length() - 1) + "," : "";
            List<String> l = lines.computeIfAbsent(b, k -> new ArrayList<>());
            long cum = 0;
            for (int i = 0; i < BUCKETS.length; i++) { cum += h.buckets[i].sum(); l.add(b + "_bucket{" + lbl + "le=\"" + fmt(BUCKETS[i]) + "\"} " + cum); }
            cum += h.buckets[BUCKETS.length].sum();
            l.add(b + "_bucket{" + lbl + "le=\"+Inf\"} " + cum);
            String tail = lbl.isEmpty() ? "" : "{" + lbl.substring(0, lbl.length() - 1) + "}";
            l.add(b + "_sum" + tail + " " + fmt(h.sum.sum()));
            l.add(b + "_count" + tail + " " + h.count.sum());
        });
        types.forEach((name, type) -> {
            if (help.containsKey(name)) sb.append("# HELP ").append(name).append(' ').append(help.get(name)).append('\n');
            sb.append("# TYPE ").append(name).append(' ').append(type).append('\n');
            List<String> l = lines.get(name);
            Collections.sort(l.subList(0, type.equals("histogram") ? 0 : l.size()));
            l.forEach(x -> sb.append(x).append('\n'));
        });
        return sb.toString();
    }

    private static String fmt(double d) {
        return d == Math.rint(d) && Math.abs(d) < 1e15 ? Long.toString((long) d) : Double.toString(d);
    }
}
