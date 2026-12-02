package tn.supcom.traceit.api.auth;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import java.time.Instant;

import java.util.Arrays;
import java.util.List;

import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class TotpServiceTest {

    // Public RFC 6238 test vector.
    // Never use this secret for a real account.

    private static final byte[] RFC_SECRET =
            "12345678901234567890"
                    .getBytes(StandardCharsets.US_ASCII);

    private final TotpService service =
            new TotpService();

    private boolean verify(
            String code,
            Instant time,
            AtomicLong lastAccepted) {

        return service.verify(
                RFC_SECRET,
                code,
                time,
                counter -> lastAccepted.getAndUpdate(
                        previous -> Math.max(
                                previous,
                                counter
                        )
                ) < counter
        );
    }

    @Test
    void rfc6238Sha1TestVectors() {

        long[] times = {
                59L,
                1111111109L,
                1111111111L,
                1234567890L,
                2000000000L,
                20000000000L
        };

        String[] expected = {
                "94287082",
                "07081804",
                "14050471",
                "89005924",
                "69279037",
                "65353130"
        };

        for (int i = 0; i < times.length; i++) {

            long counter = TotpService.counterAt(
                    Instant.ofEpochSecond(times[i])
            );

            String code = TotpService.generateCode(
                    RFC_SECRET,
                    counter,
                    8
            );

            assertEquals(
                    expected[i],
                    code,
                    "RFC vector at time " + times[i]
            );
        }
    }

    @Test
    void sixDigitCodeMatchesExpectedValue() {

        Instant now = Instant.ofEpochSecond(59);

        String code = TotpService.generateCode(
                RFC_SECRET,
                TotpService.counterAt(now),
                6
        );

        assertEquals("287082", code);

        assertTrue(
                verify(
                        code,
                        now,
                        new AtomicLong(-1)
                )
        );
    }

    @Test
    void generatedSecretsHave160Bits() {

        byte[] first = service.generateSecret();

        byte[] second = service.generateSecret();

        try {

            assertEquals(20, first.length);

            assertEquals(20, second.length);

            assertFalse(
                    Arrays.equals(first, second)
            );

        } finally {

            Arrays.fill(first, (byte) 0);

            Arrays.fill(second, (byte) 0);
        }
    }

    @Test
    void previousCurrentAndNextStepsAreAccepted() {

        Instant now =
                Instant.ofEpochSecond(1234567890L);

        long current = TotpService.counterAt(now);

        for (int offset = -1;
                offset <= 1;
                offset++) {

            String code = TotpService.generateCode(
                    RFC_SECRET,
                    current + offset,
                    6
            );

            AtomicLong lastAccepted =
                    new AtomicLong(-1);

            assertTrue(
                    verify(code, now, lastAccepted)
            );

            assertEquals(
                    current + offset,
                    lastAccepted.get()
            );
        }
    }

    @Test
    void codesOutsideAllowedWindowAreRejected() {

        Instant now =
                Instant.ofEpochSecond(1234567890L);

        long current = TotpService.counterAt(now);

        String oldCode = TotpService.generateCode(
                RFC_SECRET,
                current - 2,
                6
        );

        String futureCode = TotpService.generateCode(
                RFC_SECRET,
                current + 2,
                6
        );

        assertFalse(
                verify(
                        oldCode,
                        now,
                        new AtomicLong(-1)
                )
        );

        assertFalse(
                verify(
                        futureCode,
                        now,
                        new AtomicLong(-1)
                )
        );
    }

    @Test
    void malformedCodesAreRejected() {

        Instant now = Instant.ofEpochSecond(59);

        AtomicLong lastAccepted =
                new AtomicLong(-1);

        for (String code : new String[]{
                null,
                "",
                "12345",
                "1234567",
                "ABCDEF",
                "123 45"
        }) {

            assertFalse(
                    verify(code, now, lastAccepted)
            );
        }

        assertEquals(-1, lastAccepted.get());
    }

    @Test
    void replayedAndOlderCountersAreRejected() {

        Instant now = Instant.ofEpochSecond(59);

        AtomicLong lastAccepted =
                new AtomicLong(-1);

        assertTrue(
                verify("287082", now, lastAccepted)
        );

        assertEquals(1, lastAccepted.get());

        assertFalse(
                verify("287082", now, lastAccepted)
        );

        String previousCode =
                TotpService.generateCode(
                        RFC_SECRET,
                        0,
                        6
                );

        assertFalse(
                verify(
                        previousCode,
                        now,
                        lastAccepted
                )
        );

        String nextCode =
                TotpService.generateCode(
                        RFC_SECRET,
                        2,
                        6
                );

        assertTrue(
                verify(
                        nextCode,
                        now.plusSeconds(30),
                        lastAccepted
                )
        );

        assertEquals(2, lastAccepted.get());
    }

    @Test
    void concurrentReplayOnlyAllowsOneSuccess()
            throws Exception {

        Instant now = Instant.ofEpochSecond(59);

        AtomicLong lastAccepted =
                new AtomicLong(-1);

        try (var executor =
                     Executors.newFixedThreadPool(2)) {

            Callable<Boolean> attempt =
                    () -> verify(
                            "287082",
                            now,
                            lastAccepted
                    );

            var results = executor.invokeAll(
                    List.of(attempt, attempt)
            );

            int successes = 0;

            for (var result : results) {

                if (result.get()) {
                    successes++;
                }
            }

            assertEquals(1, successes);

            assertEquals(1, lastAccepted.get());
        }
    }
}
