package dev.credence.server.http;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Binds {@link Api} to the JDK's built-in HTTP server with one virtual thread per request. No framework: the point is that
 * the whole request path is readable in a few hundred lines. Bodies are read with a hard cap, so a client cannot make us buffer more
 * than the limit however it frames the request.
 */
public final class HttpAdapter implements AutoCloseable {
    private final HttpServer server;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final Api api;

    public HttpAdapter(Api api, int port, long maxBodyBytes, boolean loopbackOnly) throws IOException {
        this.api = api;
        InetSocketAddress addr = loopbackOnly ? new InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), port) : new InetSocketAddress(port);
        this.server = HttpServer.create(addr, 256);
        server.setExecutor(executor);
        server.createContext("/", ex -> serve(ex, maxBodyBytes));
    }

    public void start() { server.start(); }

    public int port() { return server.getAddress().getPort(); }

    private void serve(HttpExchange ex, long max) throws IOException {
        try (ex) {
            Map<String, String> headers = new HashMap<>();
            for (Map.Entry<String, List<String>> e : ex.getRequestHeaders().entrySet()) {
                if (!e.getValue().isEmpty()) headers.put(e.getKey().toLowerCase(), String.join(", ", e.getValue()));
            }
            byte[] body = ex.getRequestBody().readNBytes((int) Math.min(max + 1, Integer.MAX_VALUE));
            if (body.length > max) drain(ex.getRequestBody());
            String path = ex.getRequestURI().getRawPath();
            Resp r = api.handle(new Req(ex.getRequestMethod(), path == null || path.isEmpty() ? "/" : path, headers, body, ex.getRemoteAddress().getAddress().getHostAddress()));
            r.headers().forEach((k, v) -> ex.getResponseHeaders().set(k, v));
            boolean noBody = r.body().length == 0 || ex.getRequestMethod().equals("HEAD");
            ex.sendResponseHeaders(r.status(), noBody ? -1 : r.body().length);
            if (!noBody) {
                try (OutputStream os = ex.getResponseBody()) { os.write(r.body()); }
            }
        }
    }

    /**
     * After rejecting an oversized body we still discard a bounded amount of what the client is sending. Replying 413 and closing
     * while the client is mid-upload makes many clients report a connection reset instead of the 413; the cap keeps this from becoming
     * a way to tie up a thread (past it, we simply stop reading and let the connection close).
     */
    private static void drain(java.io.InputStream in) throws IOException {
        byte[] buf = new byte[8192];
        long left = 8L * 1024 * 1024;
        while (left > 0) {
            int n = in.read(buf, 0, (int) Math.min(buf.length, left));
            if (n < 0) return;
            left -= n;
        }
    }

    /** Graceful stop: refuse new work, let in-flight requests finish for up to {@code graceSeconds}. */
    public void stop(int graceSeconds) {
        api.setDraining(true);
        server.stop(graceSeconds);
        executor.shutdown();
        try { executor.awaitTermination(graceSeconds, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    @Override
    public void close() { stop(1); }
}
