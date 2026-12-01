package tn.supcom.traceit.api.auth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tn.supcom.traceit.audit.AuditEvent;
import tn.supcom.traceit.audit.AuditService;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AuthAuditTest {

    private static final UUID USER_ID =
            UUID.randomUUID();

    private static final UUID CORRELATION_ID =
            UUID.randomUUID();

    private final List<AuditEvent> events =
            new ArrayList<>();

    private AuthAudit audit;

    @BeforeEach
    void setUp() {

        audit = new AuthAudit();

        audit.auditService = new AuditService() {

            @Override
            public void record(AuditEvent event) {

                events.add(event);
            }

            @Override
            public boolean verifyChain() {

                return true;
            }
        };
    }

    @Test
    void successfulLoginIsRecorded() {

        audit.success(
                AuthAudit.Action.LOGIN_SUCCESS,
                USER_ID,
                "127.0.0.1",
                CORRELATION_ID
        );

        assertEquals(1, events.size());

        AuditEvent event = events.getFirst();

        assertEquals(
                USER_ID.toString(),
                event.actor()
        );

        assertEquals(
                "LOGIN_SUCCESS",
                event.action()
        );

        assertEquals(
                "SUCCESS",
                event.result()
        );

        assertEquals(
                CORRELATION_ID,
                event.correlationId()
        );
    }

    @Test
    void failedLoginIsRecorded() {

        audit.failure(
                AuthAudit.Action.LOGIN_FAILED,
                null,
                "127.0.0.1",
                CORRELATION_ID
        );

        assertEquals(1, events.size());

        AuditEvent event = events.getFirst();

        assertEquals(
                "anonymous",
                event.actor()
        );

        assertEquals(
                "LOGIN_FAILED",
                event.action()
        );

        assertEquals(
                "DENIED",
                event.result()
        );
    }

    @Test
    void accountLockIsRecorded() {

        audit.failure(
                AuthAudit.Action.ACCOUNT_LOCKED,
                null,
                "127.0.0.1",
                CORRELATION_ID
        );

        assertEquals(1, events.size());

        assertEquals(
                "ACCOUNT_LOCKED",
                events.getFirst().action()
        );
    }

    @Test
    void failedTotpIsRecorded() {

        audit.failure(
                AuthAudit.Action.TOTP_FAILED,
                USER_ID,
                "127.0.0.1",
                CORRELATION_ID
        );

        assertEquals(1, events.size());

        assertEquals(
                "TOTP_FAILED",
                events.getFirst().action()
        );

        assertEquals(
                USER_ID.toString(),
                events.getFirst().actor()
        );
    }

    @Test
    void roleElevationIsRecorded() {

        audit.success(
                AuthAudit.Action.ROLE_ELEVATION,
                USER_ID,
                "127.0.0.1",
                CORRELATION_ID
        );

        assertEquals(1, events.size());

        assertEquals(
                "ROLE_ELEVATION",
                events.getFirst().action()
        );

        assertEquals(
                "SUCCESS",
                events.getFirst().result()
        );
    }

    @Test
    void accessDenialIsRecorded() {

        audit.failure(
                AuthAudit.Action.ACCESS_DENIED,
                USER_ID,
                "127.0.0.1",
                CORRELATION_ID
        );

        assertEquals(1, events.size());

        assertEquals(
                "ACCESS_DENIED",
                events.getFirst().action()
        );

        assertEquals(
                "DENIED",
                events.getFirst().result()
        );
    }

    @Test
    void logInjectionCharactersAreRemoved() {

        audit.failure(
                AuthAudit.Action.LOGIN_FAILED,
                null,
                "127.0.0.1\r\nFAKE",
                CORRELATION_ID
        );

        String ip = events.getFirst().ip();

        assertFalse(ip.contains("\r"));

        assertFalse(ip.contains("\n"));
    }

    @Test
    void correlationIdIsPreserved() {

        audit.failure(
                AuthAudit.Action.ACCESS_DENIED,
                USER_ID,
                "127.0.0.1",
                CORRELATION_ID
        );

        AuditEvent event = events.getFirst();

        assertEquals(
                CORRELATION_ID,
                event.correlationId()
        );

        assertEquals(
                "127.0.0.1",
                event.ip()
        );
    }
}
