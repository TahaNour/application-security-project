package tn.supcom.traceit.api.auth;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;

import java.time.Instant;

import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

import java.util.function.LongPredicate;

public final class TotpService {

    private static final String ALGORITHM =
            "HmacSHA1";

    private static final int SECRET_BYTES = 20;

    private static final int TIME_STEP = 30;

    private static final int DIGITS = 6;

    private static final int WINDOW = 1;

    private static final SecureRandom RANDOM =
            new SecureRandom();

    public byte[] generateSecret() {

        byte[] secret = new byte[SECRET_BYTES];

        RANDOM.nextBytes(secret);

        return secret;
    }

    public boolean verify(
            byte[] secret,
            String code,
            Instant now,
            LongPredicate acceptCounter) {

        validateSecret(secret);

        Objects.requireNonNull(now);

        Objects.requireNonNull(acceptCounter);

        if (code == null
                || !code.matches("[0-9]{6}")) {

            return false;
        }

        long current = counterAt(now);

        byte[] received = code.getBytes(
                StandardCharsets.US_ASCII
        );

        long matchedCounter = -1;

        try {

            for (int offset = -WINDOW;
                    offset <= WINDOW;
                    offset++) {

                long candidate = current + offset;

                if (candidate < 0) {
                    continue;
                }

                byte[] expected = generateCode(
                        secret,
                        candidate,
                        DIGITS
                ).getBytes(
                        StandardCharsets.US_ASCII
                );

                try {

                    if (MessageDigest.isEqual(
                            expected, received)) {

                        matchedCounter = Math.max(
                                matchedCounter,
                                candidate
                        );
                    }

                } finally {

                    Arrays.fill(expected, (byte) 0);
                }
            }

            return matchedCounter >= 0
                    && acceptCounter.test(matchedCounter);

        } finally {

            Arrays.fill(received, (byte) 0);
        }
    }

    static long counterAt(Instant time) {

        long seconds = time.getEpochSecond();

        if (seconds < 0) {

            throw new IllegalArgumentException(
                    "Invalid TOTP time"
            );
        }

        return seconds / TIME_STEP;
    }

    static String generateCode(
            byte[] secret,
            long counter,
            int digits) {

        validateSecret(secret);

        if (counter < 0) {

            throw new IllegalArgumentException(
                    "Invalid counter"
            );
        }

        if (digits != 6 && digits != 8) {

            throw new IllegalArgumentException(
                    "Unsupported code length"
            );
        }

        byte[] counterBytes = ByteBuffer
                .allocate(Long.BYTES)
                .putLong(counter)
                .array();

        byte[] hash = null;

        try {

            Mac mac = Mac.getInstance(ALGORITHM);

            mac.init(
                    new SecretKeySpec(
                            secret,
                            ALGORITHM
                    )
            );

            hash = mac.doFinal(counterBytes);

            int offset =
                    hash[hash.length - 1] & 0x0F;

            int binary =
                    ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);

            int modulus = digits == 6
                    ? 1_000_000
                    : 100_000_000;

            int otp = binary % modulus;

            return String.format(
                    Locale.ROOT,
                    "%0" + digits + "d",
                    otp
            );

        } catch (GeneralSecurityException e) {

            throw new IllegalStateException(
                    "TOTP calculation failed",
                    e
            );

        } finally {

            if (hash != null) {

                Arrays.fill(hash, (byte) 0);
            }
        }
    }

    private static void validateSecret(byte[] secret) {

        if (secret == null
                || secret.length != SECRET_BYTES) {

            throw new IllegalArgumentException(
                    "Invalid TOTP secret"
            );
        }
    }
}
