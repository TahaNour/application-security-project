package tn.supcom.traceit.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class DevKeyServiceIntegrationTest {

    @Test
    void encryptionWithDevKeyService() {

        KeyService keyService = new DevKeyService();

        CryptoService cryptoService =
                new AesGcmCryptoService(keyService);

        byte[] original =
                "TraceIT confidential content"
                        .getBytes(StandardCharsets.UTF_8);

        byte[] encrypted = cryptoService.encrypt(
                original,
                "object-integration"
        );

        byte[] decrypted = cryptoService.decrypt(
                encrypted,
                "object-integration"
        );

        assertArrayEquals(original, decrypted);
    }

    @Test
    void wipingReturnedKeyDoesNotDestroyStoredKey() {

        KeyService keyService = new DevKeyService();

        byte[] first = keyService.secret("kek");

        byte[] reference = first.clone();

        byte[] second = null;

        try {

            Arrays.fill(first, (byte) 0);

            second = keyService.secret("kek");

            assertEquals(32, second.length);

            assertArrayEquals(reference, second);

            assertNotSame(first, second);

        } finally {

            Arrays.fill(first, (byte) 0);

            Arrays.fill(reference, (byte) 0);

            if (second != null) {
                Arrays.fill(second, (byte) 0);
            }
        }
    }

    @Test
    void differentKeyServiceCannotDecryptOldFile() {

        CryptoService firstService =
                new AesGcmCryptoService(
                        new DevKeyService()
                );

        CryptoService secondService =
                new AesGcmCryptoService(
                        new DevKeyService()
                );

        byte[] encrypted = firstService.encrypt(
                new byte[]{1, 2, 3},
                "object-restart"
        );

        assertThrows(
                SecurityException.class,
                () -> secondService.decrypt(
                        encrypted,
                        "object-restart"
                )
        );
    }
}

