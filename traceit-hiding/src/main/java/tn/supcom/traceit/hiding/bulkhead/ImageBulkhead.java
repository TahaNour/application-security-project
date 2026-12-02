package tn.supcom.traceit.hiding.bulkhead;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Bulkhead for image work (C-S1.2, SEC-RESI-01/05, threats TS-32 and TS-35).
 *
 * <ul>
 *   <li>a global semaphore bounds the jobs in flight (running + queued) whatever the
 *       executor is: the bound still holds with virtual threads or an unbounded pool;</li>
 *   <li>a per-organisation semaphore keeps one tenant from filling the whole pool;</li>
 *   <li>admission never waits: when no permit is free the caller gets
 *       {@link OverloadedException} at once (HTTP 503), so request threads are not
 *       blocked and {@code /health} stays responsive;</li>
 *   <li>the caller waits at most {@code timeout}; a late job is cancelled (interrupted).</li>
 * </ul>
 * Permits are released exactly once, by the job when it ran, or by the caller when the
 * job was cancelled before it started (otherwise a queued-then-cancelled job would leak
 * its permit forever).
 */
public class ImageBulkhead {

    private final ExecutorService executor;
    private final Semaphore global;
    private final int perTenant;
    private final Duration timeout;
    private final ConcurrentHashMap<String, Semaphore> tenants = new ConcurrentHashMap<>();

    /**
     * @param executor    where the jobs run (the managed executor in WildFly)
     * @param maxInFlight jobs admitted at the same time, running or queued
     * @param perTenant   jobs admitted at the same time for one organisation
     * @param timeout     how long the caller waits for one job
     */
    public ImageBulkhead(ExecutorService executor, int maxInFlight, int perTenant, Duration timeout) {
        if (maxInFlight < 1 || perTenant < 1 || timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("invalid bulkhead limits");
        }
        this.executor = Objects.requireNonNull(executor, "executor");
        this.global = new Semaphore(maxInFlight);
        this.perTenant = perTenant;
        this.timeout = timeout;
    }

    /**
     * Runs {@code job} in the pool and returns its result.
     *
     * @param tenant organisation id taken from the SESSION, never from the request body
     * @throws OverloadedException when the pool is full or the job is too slow (503)
     * @throws RuntimeException    the job's own runtime exception, unwrapped
     *                             (for example {@code ImageRejectedException})
     */
    public <T> T call(String tenant, Callable<T> job) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(job, "job");
        Semaphore tenantPermits = tenants.computeIfAbsent(tenant, t -> new Semaphore(perTenant));
        if (!tenantPermits.tryAcquire()) {
            throw new OverloadedException("tenant image quota in use", false);
        }
        if (!global.tryAcquire()) {
            tenantPermits.release();
            throw new OverloadedException("image pool full", false);
        }

        AtomicBoolean claimed = new AtomicBoolean();
        Runnable release = () -> {
            global.release();
            tenantPermits.release();
        };
        Callable<T> guarded = () -> {
            if (!claimed.compareAndSet(false, true)) {
                return null; // the caller gave up before we started and released the permits
            }
            try {
                return job.call();
            } finally {
                release.run();
            }
        };

        Future<T> future;
        try {
            future = executor.submit(guarded);
        } catch (RejectedExecutionException e) {
            release.run();
            throw new OverloadedException("executor queue full", false);
        }

        try {
            return future.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            if (claimed.compareAndSet(false, true)) {
                release.run(); // never started: release on its behalf
            }
            throw new OverloadedException("image job timed out", true);
        } catch (InterruptedException e) {
            future.cancel(true);
            if (claimed.compareAndSet(false, true)) {
                release.run();
            }
            Thread.currentThread().interrupt();
            throw new OverloadedException("caller interrupted", true);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException("image job failed", cause);
        }
    }

    /** Free global permits (for metrics and tests). */
    public int availablePermits() {
        return global.availablePermits();
    }
}
