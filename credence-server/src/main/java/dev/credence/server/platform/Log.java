package dev.credence.server.platform;

import dev.credence.protocol.json.Json;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Structured JSON-lines logger with defence in depth against leaking payment data:
 * values under sensitive keys are replaced, and any 13-19 digit run (card-number shaped) inside any
 * string value is masked even under an innocent key. Redaction happens at the sink so no call site can forget it.
 */
public final class Log {
    private static final Pattern SENSITIVE_KEY = Pattern.compile("(?i).*(token|secret|number|cvc|cryptogram|authorization|password|signature|mandate|api_?key).*");
    private static final Pattern PAN_SHAPED = Pattern.compile("(?<![\\d])(?:\\d[ -]?){13,19}(?![\\d])");

    private final Clock clock;
    private final Consumer<String> sink;

    public Log(Clock clock, Consumer<String> sink) {
        this.clock = clock;
        this.sink = sink;
    }

    public static Log stdout(Clock clock) { return new Log(clock, System.out::println); }

    public void info(String event, Object... kv) { emit("info", event, kv); }
    public void warn(String event, Object... kv) { emit("warn", event, kv); }
    public void error(String event, Object... kv) { emit("error", event, kv); }

    private void emit(String level, String event, Object[] kv) {
        if (kv.length % 2 != 0) throw new IllegalArgumentException("fields must be key/value pairs");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ts", clock.instant().toString());
        m.put("level", level);
        m.put("event", event);
        for (int i = 0; i < kv.length; i += 2) m.put(String.valueOf(kv[i]), clean(String.valueOf(kv[i]), kv[i + 1]));
        sink.accept(Json.write(m));
    }

    static Object clean(String key, Object v) {
        if (v == null) return null;
        if (SENSITIVE_KEY.matcher(key).matches()) return "<redacted>";
        if (v instanceof Number || v instanceof Boolean) return v;
        return PAN_SHAPED.matcher(String.valueOf(v)).replaceAll("<pan>");
    }
}
