package tn.supcom.traceit.hiding.bulkhead;

/**
 * The image pool refused or abandoned a job (C-S1.2). Maps to HTTP 503 with a
 * {@code Retry-After} header; the message is a constant that is safe to log.
 */
public class OverloadedException extends RuntimeException {

    /** True when the job was accepted but did not finish in time. */
    private final boolean timeout;

    public OverloadedException(String logMessage, boolean timeout) {
        super(logMessage, null, false, false);
        this.timeout = timeout;
    }

    public boolean isTimeout() {
        return timeout;
    }

    public int status() {
        return 503;
    }
}
