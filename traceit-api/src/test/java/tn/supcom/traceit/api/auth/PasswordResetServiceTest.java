package tn.supcom.traceit.api.auth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.*;

class PasswordResetServiceTest {

    private static final String EMAIL =
            "user@example.com";

    private static final String NEW_PASSWORD =
            "TraceIT-New-Test-Password2026!";

    private static final Instant NOW =
            Instant.parse("2026-12-01T10:00:00Z");

    private Argon2PasswordHasher hasher;

    private PasswordResetService service;

    private TestGateway gateway;

    @BeforeEach
    void setUp() {

        hasher = new Argon2PasswordHasher();

        gateway = new TestGateway();

        service = new PasswordResetService(
                new TokenService(),

                new PasswordPolicy(
                        Set.of("password1234")
                ),

                hasher,

                gateway,

                Clock.fixed(
                        NOW, ZoneOffset.UTC
                )
        );
    }

    @Test
    void knownAndUnknownAccountsUseSameRequestMethod() {

        service.requestReset(EMAIL);

        service.requestReset("unknown@example.com");

        assertEquals(2, gateway.requests);

        assertEquals(1, gateway.emailsSent);
    }

    @Test
    void validTokenResetsPassword() {

        service.requestReset(EMAIL);

        var result = service.resetPassword(
                gateway.deliveredToken,
                NEW_PASSWORD
        );

        assertEquals(
                PasswordResetService.Outcome.SUCCESS,
                result
        );

        assertTrue(
                hasher.verify(
                        NEW_PASSWORD,
                        gateway.passwordHash
                )
        );

        assertTrue(gateway.used);
    }

    @Test
    void tokenCannotBeUsedTwice() {

        service.requestReset(EMAIL);

        String token = gateway.deliveredToken;

        assertEquals(
                PasswordResetService.Outcome.SUCCESS,
                service.resetPassword(
                        token, NEW_PASSWORD
                )
        );

        assertEquals(
                PasswordResetService.Outcome.INVALID_TOKEN,
                service.resetPassword(
                        token, NEW_PASSWORD
                )
        );
    }

    @Test
    void weakPasswordIsRejected() {

        service.requestReset(EMAIL);

        assertEquals(
                PasswordResetService.Outcome.INVALID_PASSWORD,
                service.resetPassword(
                        gateway.deliveredToken,
                        "short"
                )
        );

        assertFalse(gateway.used);
    }

    @Test
    void invalidTokenIsRejected() {

        assertEquals(
                PasswordResetService.Outcome.INVALID_TOKEN,
                service.resetPassword(
                        "invalid-token",
                        NEW_PASSWORD
                )
        );
    }

    @Test
    void concurrentResetOnlyAllowsOneSuccess()
            throws Exception {

        service.requestReset(EMAIL);

        String token = gateway.deliveredToken;

        Callable<PasswordResetService.Outcome> reset =
                () -> service.resetPassword(
                        token, NEW_PASSWORD
                );

        try (var executor =
                     Executors.newFixedThreadPool(2)) {

            var results = executor.invokeAll(
                    List.of(reset, reset)
            );

            int successes = 0;

            for (var result : results) {

                if (result.get()
                        == PasswordResetService
                                .Outcome.SUCCESS) {

                    successes++;
                }
            }

            assertEquals(1, successes);
        }
    }

    private static final class TestGateway
            implements PasswordResetService.ResetGateway {

        private final UUID userId =
                UUID.randomUUID();

        private String tokenHash;

        private String deliveredToken;

        private Instant expiresAt;

        private boolean used;

        private String passwordHash;

        private int requests;

        private int emailsSent;

        @Override
        public synchronized void submitRequest(
                String email,
                TokenService.IssuedToken issued) {

            requests++;

            if (!EMAIL.equals(email)) {

                return;
            }

            tokenHash = issued.hash();

            // Simulates delivery by email.
            deliveredToken = issued.token();

            expiresAt = issued.expiresAt();

            used = false;

            emailsSent++;
        }

        @Override
        public synchronized Optional<
                PasswordResetService.ResetAccount>
                findActive(
                        String hash,
                        Instant now) {

            if (used
                    || tokenHash == null
                    || !tokenHash.equals(hash)
                    || !now.isBefore(expiresAt)) {

                return Optional.empty();
            }

            return Optional.of(
                    new PasswordResetService.ResetAccount(
                            userId, EMAIL
                    )
            );
        }

        @Override
        public synchronized boolean consumeAndReset(
                String hash,
                UUID id,
                String newPasswordHash) {

            if (!userId.equals(id)
                    || findActive(hash, NOW).isEmpty()) {

                return false;
            }

            used = true;

            passwordHash = newPasswordHash;

            return true;
        }
    }
}
