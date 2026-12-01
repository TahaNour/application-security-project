package tn.supcom.traceit.api.auth;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class PasswordPolicyTest {

    private final PasswordPolicy policy =
            new PasswordPolicy(
                    Set.of(
                            "password1234",
                            "123456789012",
                            "qwerty123456"
                    )
            );

    private static final String EMAIL =
            "user@example.com";

    @Test
    void validPasswordIsAccepted() {

        assertTrue(
                policy.isValid(
                        "TraceIT-Unique-Test-2026!",
                        EMAIL
                )
        );
    }

    @Test
    void shortPasswordIsRejected() {

        assertFalse(
                policy.isValid("short123", EMAIL)
        );
    }

    @Test
    void longPasswordIsRejected() {

        assertFalse(
                policy.isValid(
                        "a".repeat(129),
                        EMAIL
                )
        );
    }

    @Test
    void commonPasswordIsRejected() {

        assertFalse(
                policy.isValid(
                        "password1234",
                        EMAIL
                )
        );
    }

    @Test
    void passwordContainingEmailIsRejected() {

        assertFalse(
                policy.isValid(
                        "PrefixUSER@EXAMPLE.COM2026",
                        EMAIL
                )
        );
    }

    @Test
    void nullPasswordIsRejected() {

        assertFalse(
                policy.isValid(null, EMAIL)
        );
    }

    @Test
    void boundaryLengthsAreAccepted() {

        assertTrue(
                policy.isValid(
                        "Z".repeat(12),
                        EMAIL
                )
        );

        assertTrue(
                policy.isValid(
                        "Z".repeat(128),
                        EMAIL
                )
        );
    }
}
