package tn.supcom.traceit.audit;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * TEMPORARY implementation, so that B and C can code against {@link AuditService}.
 * It only writes to the technical log and is NOT tamper-evident.
 * To be replaced by the database hash chain (task A-S1.2).
 */
@ApplicationScoped
public class LoggingAuditService implements AuditService {

    private static final System.Logger LOG = System.getLogger("traceit.audit");

    @Override
    public void record(AuditEvent e) {
        LOG.log(System.Logger.Level.INFO,
                "audit actor={0} action={1} target={2} result={3} ip={4} correlationId={5}",
                LogSanitizer.clean(e.actor()),
                LogSanitizer.clean(e.action()),
                LogSanitizer.clean(e.target()),
                LogSanitizer.clean(e.result()),
                LogSanitizer.clean(e.ip()),
                e.correlationId());
    }

    @Override
    public boolean verifyChain() {
        // Fail closed: a temporary log cannot prove anything.
        throw new UnsupportedOperationException("temporary implementation: no hash chain yet");
    }
}
