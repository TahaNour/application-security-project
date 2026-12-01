package tn.supcom.traceit.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

public final class AesGcmCryptoService
        implements CryptoService {

    private static final int KEY_BYTES = 32;

    private static final int IV_BYTES = 12;

    private static final int TAG_BITS = 128;

    private static final int WRAPPED_DEK_BYTES = 40;

    private static final int MIN_BLOB_BYTES =
            IV_BYTES + WRAPPED_DEK_BYTES + TAG_BITS / 8;

    private final KeyService keyService;

    private final SecureRandom secureRandom =
            new SecureRandom();

    public AesGcmCryptoService(KeyService keyService) {

        this.keyService =
                Objects.requireNonNull(keyService);
    }

    @Override
    public byte[] encrypt(byte[] plain, String objectId) {

        Objects.requireNonNull(plain, "plain");

        byte[] aad = aadFor(objectId);

        byte[] dek = new byte[KEY_BYTES];

        byte[] kek = null;

        try {

            secureRandom.nextBytes(dek);

            byte[] iv = new byte[IV_BYTES];

            secureRandom.nextBytes(iv);

            kek = readKek();

            Cipher wrap = Cipher.getInstance("AESWrap");

            wrap.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(kek, "AES")
            );

            byte[] wrappedDek = wrap.doFinal(dek);

            Cipher cipher =
                    Cipher.getInstance("AES/GCM/NoPadding");

            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(dek, "AES"),
                    new GCMParameterSpec(TAG_BITS, iv)
            );

            cipher.updateAAD(aad);

            byte[] ct = cipher.doFinal(plain);

            return ByteBuffer.allocate(
                    IV_BYTES + WRAPPED_DEK_BYTES + ct.length
            )
                    .put(iv)
                    .put(wrappedDek)
                    .put(ct)
                    .array();

        } catch (GeneralSecurityException e) {

            throw new IllegalStateException(
                    "Encryption failed", e
            );

        } finally {

            wipe(dek);

            wipe(kek);
        }
    }

    @Override
    public byte[] decrypt(byte[] blob, String objectId) {

        Objects.requireNonNull(blob, "blob");

        byte[] aad = aadFor(objectId);

        if (blob.length < MIN_BLOB_BYTES) {

            throw new SecurityException(
                    "Invalid encrypted object"
            );
        }

        byte[] iv = Arrays.copyOfRange(
                blob, 0, IV_BYTES
        );

        byte[] wrappedDek = Arrays.copyOfRange(
                blob,
                IV_BYTES,
                IV_BYTES + WRAPPED_DEK_BYTES
        );

        byte[] ct = Arrays.copyOfRange(
                blob,
                IV_BYTES + WRAPPED_DEK_BYTES,
                blob.length
        );

        byte[] dek = null;

        byte[] kek = null;

        try {

            kek = readKek();

            Cipher wrap = Cipher.getInstance("AESWrap");

            wrap.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(kek, "AES")
            );

            dek = wrap.doFinal(wrappedDek);

            if (dek.length != KEY_BYTES) {

                throw new SecurityException(
                        "Invalid encrypted object"
                );
            }

            Cipher cipher =
                    Cipher.getInstance("AES/GCM/NoPadding");

            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(dek, "AES"),
                    new GCMParameterSpec(TAG_BITS, iv)
            );

            cipher.updateAAD(aad);

            return cipher.doFinal(ct);

        } catch (GeneralSecurityException e) {

            throw new SecurityException(
                    "Encrypted object rejected", e
            );

        } finally {

            wipe(dek);

            wipe(kek);
        }
    }

    private byte[] readKek() {

        byte[] key = keyService.secret("kek");

        if (key == null || key.length != KEY_BYTES) {

            wipe(key);

            throw new IllegalStateException(
                    "Invalid KEK configuration"
            );
        }

        return key;
    }

    private static byte[] aadFor(String objectId) {

        if (objectId == null || objectId.isBlank()) {

            throw new IllegalArgumentException(
                    "objectId is required"
            );
        }

        return objectId.getBytes(
                StandardCharsets.UTF_8
        );
    }

    private static void wipe(byte[] secret) {

        if (secret != null) {

            Arrays.fill(secret, (byte) 0);
        }
    }
}
