package dev.credence.testkit;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Minimal JUnit-5-style runner so the project's tests run with a bare JDK. Discovers {@code *Test}
 * classes under a compiled-classes directory, creates a fresh instance per test method and honours
 * {@code @BeforeEach}/{@code @AfterEach}. Filter with {@code -Dtest=substring}.
 */
public final class Runner {
    private static final long TEST_TIMEOUT_SECONDS = 90;

    private Runner() {}

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]);
        String filter = System.getProperty("test", "");
        List<String> classNames = new ArrayList<>();
        try (Stream<Path> files = Files.walk(root)) {
            files.filter(p -> p.toString().endsWith("Test.class")).sorted().forEach(p -> {
                String rel = root.relativize(p).toString();
                classNames.add(rel.substring(0, rel.length() - ".class".length()).replace('/', '.'));
            });
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        int passed = 0;
        List<String> failures = new ArrayList<>();
        ExecutorService exec = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "test");
            t.setDaemon(true);
            return t;
        });
        for (String cn : classNames) {
            Class<?> cls = Class.forName(cn);
            List<Method> tests = new ArrayList<>();
            List<Method> before = new ArrayList<>();
            List<Method> after = new ArrayList<>();
            for (Method m : cls.getDeclaredMethods()) {
                m.setAccessible(true);
                if (m.isAnnotationPresent(Test.class)) tests.add(m);
                if (m.isAnnotationPresent(BeforeEach.class)) before.add(m);
                if (m.isAnnotationPresent(AfterEach.class)) after.add(m);
            }
            tests.sort(Comparator.comparing(Method::getName));
            for (Method test : tests) {
                String id = cls.getSimpleName() + "." + test.getName();
                if (!filter.isEmpty() && !id.contains(filter)) continue;
                long t0 = System.nanoTime();
                Future<?> f = exec.submit(() -> runOne(cls, before, test, after));
                try {
                    f.get(TEST_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                    passed++;
                    System.out.printf("  PASS  %-70s %5d ms%n", id, (System.nanoTime() - t0) / 1_000_000);
                } catch (ExecutionException e) {
                    failures.add(id);
                    System.out.printf("  FAIL  %s%n        %s%n", id, e.getCause());
                    StackTraceElement[] st = e.getCause().getStackTrace();
                    for (int i = 0; i < Math.min(6, st.length); i++) System.out.println("          at " + st[i]);
                } catch (TimeoutException e) {
                    failures.add(id);
                    f.cancel(true);
                    System.out.printf("  FAIL  %s%n        timed out after %ds%n", id, TEST_TIMEOUT_SECONDS);
                }
            }
        }
        System.out.printf("%n%d passed, %d failed%n", passed, failures.size());
        if (!failures.isEmpty()) {
            failures.forEach(f -> System.out.println("  failed: " + f));
            System.exit(1);
        }
        System.exit(0);
    }

    private static Object runOne(Class<?> cls, List<Method> before, Method test, List<Method> after) throws Exception {
        var ctor = cls.getDeclaredConstructor();
        ctor.setAccessible(true);
        Object instance = ctor.newInstance();
        Throwable primary = null;
        try {
            for (Method b : before) b.invoke(instance);
            test.invoke(instance);
        } catch (InvocationTargetException e) {
            primary = e.getCause();
        }
        for (Method a : after) {
            try {
                a.invoke(instance);
            } catch (InvocationTargetException e) {
                if (primary == null) primary = e.getCause();
            }
        }
        if (primary instanceof Exception ex) throw ex;
        if (primary instanceof Error err) throw err;
        if (primary != null) throw new RuntimeException(primary);
        return null;
    }
}
