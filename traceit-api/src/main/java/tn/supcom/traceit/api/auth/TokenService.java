package tn.supcom.traceit.api.auth;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import java.time.Duration;
import java.time.Instant;

import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;

public final class TokenService {

    private static final int TOKEN_BYTES = 32;

    public static final Duration RESET_VALIDITY =
            Duration.ofMinutes(30);

    private static final SecureRandom RANDOM =
            new SecureRandom();

    private static final Base64.Encoder ENCODER =
            Base64.getUrlEncoder().withoutPadding();

    private static final Base64.Decoder DECODER =
            Base64.getUrlDecoder();

    public record IssuedToken(
            String token,
            String hash,
            Instant expiresAt
    ) {

        public boolean isExpired(Instant now) {

            return !now.isBefore(expiresAt);
        }

        @Override
        public String toString() {

            return "IssuedToken[REDACTED]";
        }
    }

    public IssuedToken issue(Instant now) {

        Objects.requireNonNull(now);

        byte[] bytes = new byte[TOKEN_BYTES];

        RANDOM.nextBytes(bytes);

        try {

            return new IssuedToken(
                    ENCODER.encodeToString(bytes),
                    sha256(bytes),
                    now.plus(RESET_VALIDITY)
            );

        } finally {

            Arrays.fill(bytes, (byte) 0);
        }
    }

    public Optional<String> hashToken(String token) {

        if (token == null
                || !token.matches("[A-Za-z0-9_-]{43}")) {

            return Optional.empty();
        }

        byte[] bytes = null;

        try {

            bytes = DECODER.decode(token);

            if (bytes.length != TOKEN_BYTES) {

                return Optional.empty();
            }

            if (!ENCODER.encodeToString(bytes)
                    .equals(token)) {

                return Optional.empty();
            }

            return Optional.of(sha256(bytes));

        } catch (IllegalArgumentException e) {

            return Optional.empty();

        } finally {

            if (bytes != null) {

                Arrays.fill(bytes, (byte) 0);
            }
        }
    }

    private static String sha256(byte[] bytes) {

        byte[] digest = null;

        try {

            MessageDigest md =
                    MessageDigest.getInstance("SHA-256");

            digest = md.digest(bytes);

            return HexFormat.of().formatHex(digest);

        } catch (NoSuchAlgorithmException e) {

            throw new IllegalStateException(
                    "SHA-256 unavailable", e
            );

        } finally {

            if (digest != null) {

                Arrays.fill(digest, (byte) 0);
            }
        }
    }
}
