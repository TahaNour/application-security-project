package tn.supcom.traceit.api.filter;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

class CsrfFilterTest {

    @Test
    void matchingTokensAreAccepted() {

        assertTrue(
                CsrfFilter.tokensMatch(
                        "test-value-a",
                        "test-value-a"
                )
        );
    }

    @Test
    void differentTokensAreRejected() {

        assertFalse(
                CsrfFilter.tokensMatch(
                        "test-value-a",
                        "test-value-b"
                )
        );
    }

    @Test
    void missingClientTokenIsRejected() {

        assertFalse(
                CsrfFilter.tokensMatch(
                        "test-value-a",
                        null
                )
        );
    }

    @Test
    void missingServerTokenIsRejected() {

        assertFalse(
                CsrfFilter.tokensMatch(
                        null,
                        "test-value-a"
                )
        );
    }

    @Test
    void emptyTokensAreRejected() {

        assertFalse(
                CsrfFilter.tokensMatch("", "")
        );
    }

    @Test
    void oversizedTokenIsRejected() {

        assertFalse(
                CsrfFilter.tokensMatch(
                        "test-value-a",
                        "a".repeat(129)
                )
        );
    }
}
