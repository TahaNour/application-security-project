package tn.supcom.traceit.api.auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class Argon2PasswordHasherTest {

    private final Argon2PasswordHasher hasher =
            new Argon2PasswordHasher();

    private static final String PASSWORD =
            "TraceIT-Test-Only-2026!";

    @Test
    void correctPasswordIsAccepted() {

        String hash = hasher.hash(PASSWORD);

        assertTrue(
                hasher.verify(PASSWORD, hash)
        );
    }

    @Test
    void incorrectPasswordIsRejected() {

        String hash = hasher.hash(PASSWORD);

        assertFalse(
                hasher.verify("wrong-password", hash)
        );
    }

    @Test
    void samePasswordProducesDifferentHashes() {

        String first = hasher.hash(PASSWORD);

        String second = hasher.hash(PASSWORD);

        assertNotEquals(first, second);

        assertTrue(hasher.verify(PASSWORD, first));

        assertTrue(hasher.verify(PASSWORD, second));
    }

    @Test
    void phcFormatAndParametersAreCorrect() {

        String hash = hasher.hash(PASSWORD);

        String[] parts = hash.split("\\$", -1);

        assertEquals(6, parts.length);

        assertEquals("argon2id", parts[1]);

        assertEquals("v=19", parts[2]);

        assertEquals(
                "m=19456,t=2,p=1",
                parts[3]
        );

        assertEquals(
                16,
                Base64.getDecoder()
                        .decode(parts[4]).length
        );

        assertEquals(
                32,
                Base64.getDecoder()
                        .decode(parts[5]).length
        );
    }

    @Test
    void invalidPhcIsRejected() {

        assertFalse(
                hasher.verify(
                        PASSWORD,
                        "invalid-phc"
                )
        );

        assertFalse(
                hasher.verify(
                        PASSWORD,
                        null
                )
        );

        String hash = hasher.hash(PASSWORD);

        assertFalse(
                hasher.verify(
                        PASSWORD,
                        hash.replace(
                                "m=19456",
                                "m=999999999"
                        )
                )
        );
    }

    /*
     * Hardware-dependent benchmark.
     *
     * The roadmap requires a hashing duration
     * between 150 and 500 milliseconds.
     *
     * Run explicitly with:
     * -Dtraceit.argon2.benchmark=true
     *
     * Excluding this benchmark from default functional
     * CI does not validate the performance requirement.
     */

    @Test
    @EnabledIfSystemProperty(
            named = "traceit.argon2.benchmark",
            matches = "true"
    )
    void hashingDurationMeetsRoadmap() {

        // JVM warm-up.
        for (int i = 0; i < 3; i++) {

            hasher.hash(PASSWORD);
        }

        double[] durations = new double[7];

        for (int i = 0; i < durations.length; i++) {

            long start = System.nanoTime();

            hasher.hash(PASSWORD);

            durations[i] =
                    (System.nanoTime() - start)
                            / 1_000_000.0;
        }

        Arrays.sort(durations);

        double median =
                durations[durations.length / 2];

        System.out.printf(
                "Argon2id median duration: %.2f ms%n",
                median
        );

        assertTrue(
                median >= 150 && median <= 500,
                "Roadmap target: 150-500 ms; actual: "
                        + median + " ms"
        );
    }
}