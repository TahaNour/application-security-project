package tn.supcom.traceit.hiding.bulkhead;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.sanitize.ImageRejectedException;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** C-S1.2: bounded pool, immediate 503, timeouts, per-organisation fairness. */
class ImageBulkheadTest {

    private final ThreadPoolExecutor pool =
            new ThreadPoolExecutor(4, 4, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(32));

    @AfterEach
    void shutdown() {
        pool.shutdownNow();
    }

    @Test
    void burstOf50RequestsOnlyGivesSuccessesOr503AndCallersAreNeverBlocked() throws Exception {
        ImageBulkhead bulkhead = new ImageBulkhead(pool, 8, 8, Duration.ofSeconds(5));
        ExecutorService clients = Executors.newFixedThreadPool(50);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger ok = new AtomicInteger();
        AtomicInteger overloaded = new AtomicInteger();
        AtomicInteger slowRejections = new AtomicInteger();
        List<Future<?>> futures = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            futures.add(clients.submit(() -> {
                go.await();
                long start = System.nanoTime();
                try {
                    bulkhead.call("org-1", () -> {
                        Thread.sleep(300); // simulated decoding
                        return "done";
                    });
                    ok.incrementAndGet();
                } catch (OverloadedException e) {
                    overloaded.incrementAndGet();
                    if (System.nanoTime() - start > 100_000_000L) {
                        slowRejections.incrementAndGet();
                    }
                }
                return null;
            }));
        }
        go.countDown();
        for (Future<?> f : futures) {
            f.get(10, TimeUnit.SECONDS); // any unexpected exception would surface here
        }
        clients.shutdown();
        assertEquals(50, ok.get() + overloaded.get());
        assertTrue(ok.get() >= 8, "at least the admitted jobs succeed: " + ok.get());
        assertTrue(overloaded.get() > 0, "the burst must be shed");
        // Request threads (the ones that also serve /health) are never parked on the pool.
        assertEquals(0, slowRejections.get(), "a refusal is immediate, never queued");
        assertEquals(8, bulkhead.availablePermits(), "no permit leaked");
    }

    @Test
    void aSlowJobTimesOutAndReleasesItsPermits() throws Exception {
        ImageBulkhead bulkhead = new ImageBulkhead(pool, 2, 2, Duration.ofMillis(100));
        OverloadedException e = assertThrows(OverloadedException.class,
                () -> bulkhead.call("org", () -> {
                    Thread.sleep(5_000);
                    return null;
                }));
        assertTrue(e.isTimeout());
        assertEquals(503, e.status());
        waitForPermits(bulkhead, 2); // the interrupted job gives its permits back
    }

    @Test
    void aQueuedJobCancelledBeforeStartingDoesNotLeakItsPermits() throws Exception {
        ThreadPoolExecutor single = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(4));
        try {
            ImageBulkhead bulkhead = new ImageBulkhead(single, 4, 4, Duration.ofMillis(150));
            CountDownLatch release = new CountDownLatch(1);
            single.submit(() -> {
                release.await(); // occupies the only thread, outside the bulkhead
                return null;
            });
            assertThrows(OverloadedException.class, () -> bulkhead.call("org", () -> "never runs"));
            release.countDown();
            waitForPermits(bulkhead, 4);
        } finally {
            single.shutdownNow();
        }
    }

    @Test
    void oneOrganisationCannotTakeTheWholePool() throws Exception {
        ImageBulkhead bulkhead = new ImageBulkhead(pool, 8, 1, Duration.ofSeconds(5));
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch finish = new CountDownLatch(1);
        ExecutorService client = Executors.newSingleThreadExecutor();
        Future<String> first = client.submit(() -> bulkhead.call("org-A", () -> {
            started.countDown();
            finish.await();
            return "A";
        }));
        started.await();
        assertThrows(OverloadedException.class, () -> bulkhead.call("org-A", () -> "second A"));
        assertEquals("B", bulkhead.call("org-B", () -> "B"));
        finish.countDown();
        assertEquals("A", first.get(5, TimeUnit.SECONDS));
        client.shutdown();
    }

    @Test
    void theJobsOwnRejectionIsRethrownUnchanged() {
        ImageBulkhead bulkhead = new ImageBulkhead(pool, 2, 2, Duration.ofSeconds(5));
        ImageRejectedException rejection =
                new ImageRejectedException(ImageRejectedException.Reason.TOO_LARGE, "bomb");
        ImageRejectedException thrown = assertThrows(ImageRejectedException.class,
                () -> bulkhead.call("org", () -> {
                    throw rejection;
                }));
        assertSame(rejection, thrown);
        assertEquals(2, bulkhead.availablePermits());
    }

    @Test
    void aFullExecutorQueueGives503() {
        ThreadPoolExecutor tiny = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(1));
        try {
            ImageBulkhead bulkhead = new ImageBulkhead(tiny, 10, 10, Duration.ofSeconds(5));
            CountDownLatch hold = new CountDownLatch(1);
            tiny.submit(() -> {
                hold.await();
                return null;
            });
            tiny.submit(() -> null); // fills the queue
            assertThrows(OverloadedException.class, () -> bulkhead.call("org", () -> "x"));
            assertEquals(10, bulkhead.availablePermits());
            hold.countDown();
        } finally {
            tiny.shutdownNow();
        }
    }

    private static void waitForPermits(ImageBulkhead bulkhead, int expected) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (bulkhead.availablePermits() != expected && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(expected, bulkhead.availablePermits());
    }
}
