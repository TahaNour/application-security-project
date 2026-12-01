package tn.supcom.traceit.api.auth;

import jakarta.security.enterprise.credential.UsernamePasswordCredential;

import jakarta.security.enterprise.identitystore.CredentialValidationResult;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class Argon2IdentityStoreTest {

    private static final String EMAIL =
            "user@example.com";

    private static final String PASSWORD =
            "TraceIT-Test-Only-2026!";

    private static final UUID USER_ID =
            UUID.randomUUID();

    private static Argon2IdentityStore identityStore;

    @BeforeAll
    static void setUp() {

        Argon2PasswordHasher hasher =
                new Argon2PasswordHasher();

        String hash = hasher.hash(PASSWORD);

        Map<String, Argon2IdentityStore.Account> accounts =
                Map.of(
                    EMAIL,

                    new Argon2IdentityStore.Account(
                            USER_ID,
                            EMAIL,
                            hash,
                            true
                    ),

                    "disabled@example.com",

                    new Argon2IdentityStore.Account(
                            UUID.randomUUID(),
                            "disabled@example.com",
                            hash,
                            false
                    )
                );

        identityStore = new Argon2IdentityStore(
                hasher,
                email -> Optional.ofNullable(
                        accounts.get(email)
                )
        );
    }

    private CredentialValidationResult validate(
            String email,
            String password) {

        return identityStore.validate(
                new UsernamePasswordCredential(
                        email,
                        password
                )
        );
    }

    @Test
    void correctCredentialsAreAccepted() {

        CredentialValidationResult result =
                validate(EMAIL, PASSWORD);

        assertEquals(
                CredentialValidationResult.Status.VALID,
                result.getStatus()
        );

        assertEquals(
                USER_ID.toString(),
                result.getCallerPrincipal().getName()
        );
    }

    @Test
    void wrongPasswordIsRejected() {

        CredentialValidationResult result =
                validate(EMAIL, "incorrect-password");

        assertEquals(
                CredentialValidationResult.Status.INVALID,
                result.getStatus()
        );
    }

    @Test
    void unknownAccountIsRejected() {

        CredentialValidationResult result =
                validate(
                        "unknown@example.com",
                        PASSWORD
                );

        assertEquals(
                CredentialValidationResult.Status.INVALID,
                result.getStatus()
        );
    }

    @Test
    void disabledAccountIsRejected() {

        CredentialValidationResult result =
                validate(
                        "disabled@example.com",
                        PASSWORD
                );

        assertEquals(
                CredentialValidationResult.Status.INVALID,
                result.getStatus()
        );
    }

    @Test
    void emailNormalizationWorks() {

        CredentialValidationResult result =
                validate(
                        "USER@EXAMPLE.COM",
                        PASSWORD
                );

        assertEquals(
                CredentialValidationResult.Status.VALID,
                result.getStatus()
        );
    }

    @Test
    void passwordVerificationDoesNotGrantRoles() {

        CredentialValidationResult result =
                validate(EMAIL, PASSWORD);

        assertEquals(
                CredentialValidationResult.Status.VALID,
                result.getStatus()
        );

        assertTrue(
                result.getCallerGroups().isEmpty()
        );
    }

    @Test
    void timingDifferenceRemainsBelow50Milliseconds() {

        String invalidPassword =
                "incorrect-password";

        String unknownEmail =
                "unknown@example.com";

        // JVM warm-up.

        for (int i = 0; i < 5; i++) {

            validate(EMAIL, invalidPassword);

            validate(unknownEmail, invalidPassword);
        }

        int repetitions = 30;

        double[] existing =
                new double[repetitions];

        double[] unknown =
                new double[repetitions];

        for (int i = 0; i < repetitions; i++) {

            if (i % 2 == 0) {

                existing[i] = measure(
                        EMAIL, invalidPassword
                );

                unknown[i] = measure(
                        unknownEmail, invalidPassword
                );

            } else {

                unknown[i] = measure(
                        unknownEmail, invalidPassword
                );

                existing[i] = measure(
                        EMAIL, invalidPassword
                );
            }
        }

        Arrays.sort(existing);

        Arrays.sort(unknown);

        double existingMedian =
                median(existing);

        double unknownMedian =
                median(unknown);

        double difference = Math.abs(
                existingMedian - unknownMedian
        );

        System.out.printf(
                "Existing account median: %.2f ms%n",
                existingMedian
        );

        System.out.printf(
                "Unknown account median: %.2f ms%n",
                unknownMedian
        );

        System.out.printf(
                "Timing difference: %.2f ms%n",
                difference
        );

        assertTrue(
                difference < 50,
                "Timing difference exceeds 50 ms"
        );
    }

    private double measure(
            String email,
            String password) {

        long start = System.nanoTime();

        CredentialValidationResult result =
                validate(email, password);

        long end = System.nanoTime();

        assertEquals(
                CredentialValidationResult.Status.INVALID,
                result.getStatus()
        );

        return (end - start) / 1_000_000.0;
    }

    private static double median(double[] values) {

        int middle = values.length / 2;

        return (
                values[middle - 1]
                + values[middle]
        ) / 2.0;
    }
}
