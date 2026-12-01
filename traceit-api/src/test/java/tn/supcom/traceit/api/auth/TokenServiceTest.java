package tn.supcom.traceit.api.auth;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.security.MessageDigest;

import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class TokenServiceTest {

    private final TokenService service =
            new TokenService();

    private static final Instant NOW =
            Instant.parse("2026-12-01T10:00:00Z");

    @Test
    void tokenContains256Bits() {

        var issued = service.issue(NOW);

        byte[] decoded = Base64.getUrlDecoder()
                .decode(issued.token());

        assertEquals(32, decoded.length);

        assertEquals(43, issued.token().length());
    }

    @Test
    void generatedTokensAreDifferent() {

        var first = service.issue(NOW);

        var second = service.issue(NOW);

        assertNotEquals(first.token(), second.token());

        assertNotEquals(first.hash(), second.hash());
    }

    @Test
    void tokenHashUsesSha256() throws Exception {

        var issued = service.issue(NOW);

        byte[] decoded = Base64.getUrlDecoder()
                .decode(issued.token());

        byte[] digest = MessageDigest
                .getInstance("SHA-256")
                .digest(decoded);

        String expected =
                HexFormat.of().formatHex(digest);

        assertEquals(expected, issued.hash());

        assertEquals(64, issued.hash().length());

        assertEquals(
                issued.hash(),
                service.hashToken(issued.token())
                        .orElseThrow()
        );
    }

    @Test
    void tokenExpiresAfterThirtyMinutes() {

        var issued = service.issue(NOW);

        assertEquals(
                NOW.plusSeconds(1800),
                issued.expiresAt()
        );

        assertFalse(
                issued.isExpired(
                        NOW.plusSeconds(1799)
                )
        );

        assertTrue(
                issued.isExpired(
                        NOW.plusSeconds(1800)
                )
        );
    }

    @Test
    void malformedTokensAreRejected() {

        for (String token : new String[]{
                null,
                "",
                "invalid-token",
                "a".repeat(42),
                "a".repeat(44),
                "*".repeat(43)
        }) {

            assertTrue(
                    service.hashToken(token).isEmpty()
            );
        }
    }

    @Test
    void modifiedTokenHasDifferentHash() {

        var issued = service.issue(NOW);

        String token = issued.token();

        char replacement =
                token.charAt(0) == 'A' ? 'B' : 'A';

        String modified =
                replacement + token.substring(1);

        assertNotEquals(
                issued.hash(),
                service.hashToken(modified)
                        .orElseThrow()
        );
    }

    @Test
    void tokenIsNotExposedByToString() {

        var issued = service.issue(NOW);

        assertFalse(
                issued.toString()
                        .contains(issued.token())
        );

        assertFalse(
                issued.toString()
                        .contains(issued.hash())
        );
    }
}

