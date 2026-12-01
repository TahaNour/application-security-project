package tn.supcom.traceit.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import org.junit.jupiter.api.Test;

class LogSanitizerTest {

    @Test
    void nullBecomesEmptyString() {
        assertEquals("", LogSanitizer.clean(null));
    }

    @Test
    void plainTextIsUnchanged() {
        assertEquals("alice@example.org", LogSanitizer.clean("alice@example.org"));
    }

    @Test
    void crlfCannotForgeALogLine() {
        String cleaned = LogSanitizer.clean("a\r\nFAKE line");
        assertEquals("a__FAKE line", cleaned);
        assertFalse(cleaned.contains("\n"));
        assertFalse(cleaned.contains("\r"));
    }

    @Test
    void unicodeLineSeparatorsAreReplaced() {
        assertEquals("a_b_c", LogSanitizer.clean("a\u2028b\u2029c"));
    }

    @Test
    void valueIsTruncatedToTwoHundredCharacters() {
        assertEquals(200, LogSanitizer.clean("x".repeat(500)).length());
    }
}
