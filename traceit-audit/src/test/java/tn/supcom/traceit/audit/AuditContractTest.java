package tn.supcom.traceit.audit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuditContractTest {

    @Test
    void eventRequiresAnActor() {
        assertThrows(NullPointerException.class,
                () -> new AuditEvent(null, "LOGIN_FAILED", null, "FAILURE", null, UUID.randomUUID()));
    }

    @Test
    void eventRequiresACorrelationId() {
        assertThrows(NullPointerException.class,
                () -> new AuditEvent("alice", "LOGIN_FAILED", null, "FAILURE", null, null));
    }

    @Test
    void temporaryServiceAcceptsAValidEvent() {
        AuditEvent event = new AuditEvent("alice", "LOGIN", null, "SUCCESS", "127.0.0.1", UUID.randomUUID());
        assertDoesNotThrow(() -> new LoggingAuditService().record(event));
    }

    @Test
    void temporaryServiceFailsClosedOnChainVerification() {
        assertThrows(UnsupportedOperationException.class, () -> new LoggingAuditService().verifyChain());
    }
}
