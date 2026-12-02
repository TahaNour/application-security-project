package tn.supcom.traceit.api.auth;

import jakarta.security.enterprise.identitystore
        .CredentialValidationResult;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import java.util.Set;
import java.util.UUID;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class LoginAttemptGuardTest {

    private static final String EMAIL =
            "user@example.com";

    private static final String IP =
            "192.0.2.10";

    private MutableClock clock;

    private LoginAttemptGuard guard;

    @BeforeEach
    void setUp() {

        clock = new MutableClock(
                Instant.parse(
                        "2026-12-01T10:00:00Z"
                )
        );

        guard = new LoginAttemptGuard(clock);
    }

    private LoginAttemptGuard.Result fail(
            String email,
            String ip) {

        return guard.verify(
                email,
                ip,
                () -> CredentialValidationResult.INVALID_RESULT
        );
    }

    private CredentialValidationResult validCredential() {

        return new CredentialValidationResult(
                UUID.randomUUID().toString(),
                Set.of()
        );
    }

    @Test
    void firstFourFailuresAreNotLocked() {

        for (int i = 0; i < 4; i++) {

            assertEquals(
                    LoginAttemptGuard.Outcome.INVALID,
                    fail(EMAIL, IP).outcome()
            );
        }
    }

    @Test
    void sixthAttemptIsBlockedAfterFiveFailures() {

        for (int i = 0; i < 5; i++) {

            fail(EMAIL, IP);
        }

        AtomicInteger calls = new AtomicInteger();

        LoginAttemptGuard.Result result =
                guard.verify(
                        EMAIL,
                        IP,
                        () -> {

                            calls.incrementAndGet();

                            return validCredential();
                        }
                );

        assertEquals(
                LoginAttemptGuard.Outcome.LOCKED,
                result.outcome()
        );

        assertEquals(0, calls.get());
    }

    @Test
    void blockExpiresAfterFifteenMinutes() {

        for (int i = 0; i < 5; i++) {

            fail(EMAIL, IP);
        }

        clock.advance(
                Duration.ofMinutes(14)
                        .plusSeconds(59)
        );

        assertEquals(
                LoginAttemptGuard.Outcome.LOCKED,
                fail(EMAIL, IP).outcome()
        );

        clock.advance(Duration.ofSeconds(1));

        assertEquals(
                LoginAttemptGuard.Outcome.VERIFIED,
                guard.verify(
                        EMAIL,
                        IP,
                        this::validCredential
                ).outcome()
        );
    }

    @Test
    void sameAccountFromDifferentIpIsNotBlocked() {

        for (int i = 0; i < 5; i++) {

            fail(EMAIL, IP);
        }

        assertEquals(
                LoginAttemptGuard.Outcome.VERIFIED,
                guard.verify(
                        EMAIL,
                        "192.0.2.20",
                        this::validCredential
                ).outcome()
        );
    }

    @Test
    void differentAccountFromSameIpIsNotPairBlocked() {

        for (int i = 0; i < 5; i++) {

            fail(EMAIL, IP);
        }

        assertEquals(
                LoginAttemptGuard.Outcome.VERIFIED,
                guard.verify(
                        "other@example.com",
                        IP,
                        this::validCredential
                ).outcome()
        );
    }

    @Test
    void twentiethFailureTriggersIpLimit() {

        for (int i = 0; i < 19; i++) {

            assertEquals(
                    LoginAttemptGuard.Outcome.INVALID,
                    fail(
                            "user" + i + "@example.com",
                            IP
                    ).outcome()
            );
        }

        LoginAttemptGuard.Result twentieth =
                fail("last@example.com", IP);

        assertEquals(
                LoginAttemptGuard.Outcome.IP_LIMIT,
                twentieth.outcome()
        );

        assertEquals(
                600,
                twentieth.retryAfterSeconds()
        );

        assertEquals(
                LoginAttemptGuard.Outcome.IP_LIMIT,
                fail("another@example.com", IP).outcome()
        );
    }

    @Test
    void ipLimitExpiresAfterTenMinutes() {

        for (int i = 0; i < 20; i++) {

            fail(
                    "user" + i + "@example.com",
                    IP
            );
        }

        clock.advance(Duration.ofMinutes(10));

        assertEquals(
                LoginAttemptGuard.Outcome.VERIFIED,
                guard.verify(
                        "new@example.com",
                        IP,
                        this::validCredential
                ).outcome()
        );
    }

    @Test
    void successfulLoginResetsPairFailures() {

        for (int i = 0; i < 4; i++) {

            fail(EMAIL, IP);
        }

        assertEquals(
                LoginAttemptGuard.Outcome.VERIFIED,
                guard.verify(
                        EMAIL,
                        IP,
                        this::validCredential
                ).outcome()
        );

        for (int i = 0; i < 4; i++) {

            assertEquals(
                    LoginAttemptGuard.Outcome.INVALID,
                    fail(EMAIL, IP).outcome()
            );
        }
    }

    @Test
    void capacityFailureDoesNotCountAsInvalidPassword() {

        for (int i = 0; i < 10; i++) {

            LoginAttemptGuard.Result result =
                    guard.verify(
                            EMAIL,
                            IP,
                            () -> {

                                throw new Argon2PasswordHasher
                                        .HashCapacityExceededException();
                            }
                    );

            assertEquals(
                    LoginAttemptGuard.Outcome.BUSY,
                    result.outcome()
            );
        }

        assertEquals(
                LoginAttemptGuard.Outcome.VERIFIED,
                guard.verify(
                        EMAIL,
                        IP,
                        this::validCredential
                ).outcome()
        );
    }

    @Test
    void emailNormalizationCannotBypassBlock() {

        for (int i = 0; i < 5; i++) {

            fail(EMAIL, IP);
        }

        assertEquals(
                LoginAttemptGuard.Outcome.LOCKED,
                fail(
                        "USER@EXAMPLE.COM",
                        IP
                ).outcome()
        );
    }

    @Test
    void concurrentAttemptCannotExceedPairLimit()
            throws Exception {

        for (int i = 0; i < 4; i++) {

            fail(EMAIL, IP);
        }

        CountDownLatch started =
                new CountDownLatch(1);

        CountDownLatch release =
                new CountDownLatch(1);

        var executor =
                Executors.newSingleThreadExecutor();

        try {

            var future = executor.submit(
                    () -> guard.verify(
                            EMAIL,
                            IP,
                            () -> {

                                started.countDown();

                                try {

                                    if (!release.await(
                                            5,
                                            TimeUnit.SECONDS)) {

                                        throw new IllegalStateException(
                                                "Test timeout"
                                        );
                                    }

                                } catch (InterruptedException e) {

                                    Thread.currentThread().interrupt();

                                    throw new IllegalStateException(e);
                                }

                                return CredentialValidationResult
                                        .INVALID_RESULT;
                            }
                    )
            );

            assertTrue(
                    started.await(5, TimeUnit.SECONDS)
            );

            assertEquals(
                    LoginAttemptGuard.Outcome.BUSY,
                    fail(EMAIL, IP).outcome()
            );

            release.countDown();

            assertEquals(
                    LoginAttemptGuard.Outcome.INVALID,
                    future.get(
                            5,
                            TimeUnit.SECONDS
                    ).outcome()
            );

            assertEquals(
                    LoginAttemptGuard.Outcome.LOCKED,
                    fail(EMAIL, IP).outcome()
            );

        } finally {

            release.countDown();

            executor.shutdownNow();
        }
    }

    private static final class MutableClock
            extends Clock {

        private Instant now;

        MutableClock(Instant now) {

            this.now = now;
        }

        void advance(Duration duration) {

            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {

            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {

            return Clock.fixed(now, zone);
        }

        @Override
        public Instant instant() {

            return now;
        }
    }
}
