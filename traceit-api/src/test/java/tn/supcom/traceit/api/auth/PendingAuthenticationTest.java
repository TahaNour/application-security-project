package tn.supcom.traceit.api.auth;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PendingAuthenticationTest {

    private static final UUID USER_ID =
            UUID.randomUUID();

    private static final Instant START =
            Instant.parse(
                    "2026-12-01T10:00:00Z"
            );

    @Test
    void initialStateIsPasswordVerified() {

        PendingAuthentication pending =
                PendingAuthentication.start(
                        USER_ID, START
                );

        assertEquals(
                USER_ID,
                pending.userId()
        );

        assertEquals(
                "PASSWORD_VERIFIED",
                PendingAuthentication.STATE
        );

        assertEquals(
                0,
                pending.failedAttempts()
        );

        assertTrue(
                pending.canAttempt(START)
        );
    }

    @Test
    void expirationIsFiveMinutes() {

        PendingAuthentication pending =
                PendingAuthentication.start(
                        USER_ID, START
                );

        assertEquals(
                START.plusSeconds(300),
                pending.expiresAt()
        );
    }

    @Test
    void validBeforeExpiration() {

        PendingAuthentication pending =
                PendingAuthentication.start(
                        USER_ID, START
                );

        assertTrue(
                pending.canAttempt(
                        START.plusSeconds(299)
                )
        );
    }

    @Test
    void rejectedAtExpiration() {

        PendingAuthentication pending =
                PendingAuthentication.start(
                        USER_ID, START
                );

        assertTrue(
                pending.isExpired(
                        START.plusSeconds(300)
                )
        );

        assertFalse(
                pending.canAttempt(
                        START.plusSeconds(300)
                )
        );
    }

    @Test
    void fourFailuresStillAllowAttempt() {

        PendingAuthentication pending =
                PendingAuthentication.start(
                        USER_ID, START
                );

        for (int i = 0; i < 4; i++) {

            pending = pending.recordFailure();
        }

        assertEquals(
                4,
                pending.failedAttempts()
        );

        assertTrue(
                pending.canAttempt(START)
        );
    }

    @Test
    void fifthFailureLocksAuthentication() {

        PendingAuthentication pending =
                PendingAuthentication.start(
                        USER_ID, START
                );

        for (int i = 0; i < 5; i++) {

            pending = pending.recordFailure();
        }

        assertEquals(
                5,
                pending.failedAttempts()
        );

        assertTrue(
                pending.isLocked()
        );

        assertFalse(
                pending.canAttempt(START)
        );
    }

    @Test
    void failuresDoNotExtendExpiration() {

        PendingAuthentication original =
                PendingAuthentication.start(
                        USER_ID, START
                );

        PendingAuthentication updated =
                original.recordFailure();

        assertEquals(
                original.expiresAt(),
                updated.expiresAt()
        );

        assertEquals(
                0,
                original.failedAttempts()
        );

        assertEquals(
                1,
                updated.failedAttempts()
        );
    }
}
