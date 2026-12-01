package tn.supcom.traceit.crypto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AesGcmCryptoServiceTest {

    private byte[] testKek;

    private CryptoService cryptoService;

    @BeforeEach
    void setUp() {

        testKek = new byte[32];

        new SecureRandom().nextBytes(testKek);

        KeyService testKeyService = new KeyService() {

            @Override
            public byte[] secret(String alias) {

                assertEquals("kek", alias);

                return testKek.clone();
            }

            @Override
            public byte[] derive(
                    String purpose,
                    byte[] context) {

                throw new UnsupportedOperationException();
            }
        };

        cryptoService =
                new AesGcmCryptoService(testKeyService);
    }

    @AfterEach
    void cleanSecrets() {

        Arrays.fill(testKek, (byte) 0);
    }

    @Test
    void encryptionAndDecryptionRoundTrip() {

        byte[] original = "TraceIT confidential image"
                .getBytes(StandardCharsets.UTF_8);

        byte[] encrypted = cryptoService.encrypt(
                original,
                "object-001"
        );

        byte[] decrypted = cryptoService.decrypt(
                encrypted,
                "object-001"
        );

        assertArrayEquals(original, decrypted);

        assertFalse(Arrays.equals(original, encrypted));

        assertEquals(
                original.length + 68,
                encrypted.length
        );
    }

    @Test
    void modifiedCiphertextIsRejected() {

        byte[] original = {10, 20, 30, 40};

        byte[] encrypted = cryptoService.encrypt(
                original,
                "object-002"
        );

        // First ciphertext byte after IV and wrapped DEK.
        encrypted[52] ^= 1;

        assertThrows(
                SecurityException.class,
                () -> cryptoService.decrypt(
                        encrypted,
                        "object-002"
                )
        );
    }

    @Test
    void wrongObjectIdIsRejected() {

        byte[] original = {10, 20, 30};

        byte[] encrypted = cryptoService.encrypt(
                original,
                "object-A"
        );

        assertThrows(
                SecurityException.class,
                () -> cryptoService.decrypt(
                        encrypted,
                        "object-B"
                )
        );
    }

    @Test
    void swappedFilesAreRejected(
            @TempDir Path directory)
            throws Exception {

        byte[] originalA = {1, 2, 3};

        byte[] originalB = {4, 5, 6};

        Path fileA = directory.resolve("object-A.enc");

        Path fileB = directory.resolve("object-B.enc");

        Path temporary = directory.resolve("swap.tmp");

        Files.write(
                fileA,
                cryptoService.encrypt(
                        originalA, "object-A"
                )
        );

        Files.write(
                fileB,
                cryptoService.encrypt(
                        originalB, "object-B"
                )
        );

        assertArrayEquals(
                originalA,
                cryptoService.decrypt(
                        Files.readAllBytes(fileA),
                        "object-A"
                )
        );

        assertArrayEquals(
                originalB,
                cryptoService.decrypt(
                        Files.readAllBytes(fileB),
                        "object-B"
                )
        );

        // Simulate permutation on the storage volume.

        Files.move(fileA, temporary);

        Files.move(fileB, fileA);

        Files.move(temporary, fileB);

        assertThrows(
                SecurityException.class,
                () -> cryptoService.decrypt(
                        Files.readAllBytes(fileA),
                        "object-A"
                )
        );

        assertThrows(
                SecurityException.class,
                () -> cryptoService.decrypt(
                        Files.readAllBytes(fileB),
                        "object-B"
                )
        );
    }

    @Test
    void oneHundredThousandNoncesWithoutCollision() {

        Set<String> nonces = new HashSet<>();

        byte[] original = {1, 2, 3, 4};

        for (int i = 0; i < 100_000; i++) {

            byte[] encrypted = cryptoService.encrypt(
                    original,
                    "object-" + i
            );

            byte[] nonce = Arrays.copyOfRange(
                    encrypted,
                    0,
                    12
            );

            String base64Nonce =
                    Base64.getEncoder()
                            .encodeToString(nonce);

            assertTrue(
                    nonces.add(base64Nonce),
                    "Nonce collision detected"
            );
        }

        assertEquals(100_000, nonces.size());

        System.out.println(
                "100000 encryptions completed"
        );

        System.out.println(
                "Unique nonces: " + nonces.size()
        );

        System.out.println(
                "Nonce collisions: 0"
        );
    }

    @Test
    void modifiedWrappedDekIsRejected() {

        byte[] encrypted = cryptoService.encrypt(
                new byte[]{1, 2, 3},
                "object-C"
        );

        encrypted[12] ^= 1;

        assertThrows(
                SecurityException.class,
                () -> cryptoService.decrypt(
                        encrypted,
                        "object-C"
                )
        );
    }
}
