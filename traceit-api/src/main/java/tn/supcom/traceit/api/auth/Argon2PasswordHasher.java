package tn.supcom.traceit.api.auth;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.concurrent.Semaphore;

public class Argon2PasswordHasher {

    private static final int MEMORY_KIB = 19456;

    private static final int ITERATIONS = 2;

    private static final int PARALLELISM = 1;

    private static final int SALT_BYTES = 16;

    private static final int HASH_BYTES = 32;

    private static final SecureRandom RANDOM =
            new SecureRandom();

    private static final Semaphore HASH_SLOTS =
            new Semaphore(8);

    private static final Base64.Encoder ENCODER =
            Base64.getEncoder().withoutPadding();

    private static final Base64.Decoder DECODER =
            Base64.getDecoder();

    public String hash(String password) {

        Objects.requireNonNull(password, "password");

        byte[] salt = new byte[SALT_BYTES];

        RANDOM.nextBytes(salt);

        byte[] result = null;

        try {

            result = derive(password, salt);

            return "$argon2id$v=19$m=19456,t=2,p=1$"
                    + ENCODER.encodeToString(salt)
                    + "$"
                    + ENCODER.encodeToString(result);

        } finally {

            wipe(result);

            wipe(salt);
        }
    }

    public boolean verify(
            String password,
            String phc) {

        if (password == null || phc == null) {
            return false;
        }

        String[] parts = phc.split("\\$", -1);

        if (parts.length != 6
                || !parts[0].isEmpty()
                || !"argon2id".equals(parts[1])
                || !"v=19".equals(parts[2])
                || !"m=19456,t=2,p=1".equals(parts[3])
                || !parts[4].matches("[A-Za-z0-9+/]{22}")
                || !parts[5].matches("[A-Za-z0-9+/]{43}")) {

            return false;
        }

        byte[] salt = null;

        byte[] expected = null;

        byte[] actual = null;

        try {

            salt = DECODER.decode(parts[4]);

            expected = DECODER.decode(parts[5]);

            if (salt.length != SALT_BYTES
                    || expected.length != HASH_BYTES) {

                return false;
            }

            actual = derive(password, salt);

            return MessageDigest.isEqual(
                    expected,
                    actual
            );

        } catch (IllegalArgumentException e) {

            return false;

        } finally {

            wipe(salt);

            wipe(expected);

            wipe(actual);
        }
    }

    private byte[] derive(
            String password,
            byte[] salt) {

        if (!HASH_SLOTS.tryAcquire()) {

            throw new HashCapacityExceededException();
        }

        byte[] passwordBytes = null;

        byte[] result = null;

        Argon2Parameters parameters = null;

        try {

            passwordBytes = password.getBytes(
                    StandardCharsets.UTF_8
            );

            parameters = new Argon2Parameters.Builder(
                    Argon2Parameters.ARGON2_id
            )
                    .withVersion(
                            Argon2Parameters.ARGON2_VERSION_13
                    )
                    .withMemoryAsKB(MEMORY_KIB)
                    .withIterations(ITERATIONS)
                    .withParallelism(PARALLELISM)
                    .withSalt(salt)
                    .build();

            Argon2BytesGenerator generator =
                    new Argon2BytesGenerator();

            generator.init(parameters);

            result = new byte[HASH_BYTES];

            generator.generateBytes(
                    passwordBytes,
                    result
            );

            return result.clone();

        } finally {

            wipe(passwordBytes);

            wipe(result);

            if (parameters != null) {
                parameters.clear();
            }

            HASH_SLOTS.release();
        }
    }

    private static void wipe(byte[] data) {

        if (data != null) {

            Arrays.fill(data, (byte) 0);
        }
    }

    public static class HashCapacityExceededException
            extends RuntimeException {

        public HashCapacityExceededException() {

            super("Password hashing capacity exceeded");
        }
    }
}
