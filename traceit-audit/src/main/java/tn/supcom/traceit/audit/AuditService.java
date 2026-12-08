package tn.supcom.traceit.audit;

/**
 * Tamper-evident audit log (frozen contract, owner: A).
 *
 * Final behaviour (sprint 1 and 2): append-only table, each row chained to the
 * previous one with SHA-256, written in the same JTA transaction as the business
 * action. Until then, a temporary implementation only writes to the technical log.
 */
public interface AuditService {

    /** Records one event. Must never receive secrets. */
    void record(AuditEvent event);

    /** Written in its own transaction: survives a rollback (access denials, failed logins). */
    default void recordIndependent(AuditEvent event) { record(event); }

    /** Verifies the whole hash chain; false means the log was altered. */
    boolean verifyChain();
}
