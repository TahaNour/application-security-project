package tn.supcom.traceit.hiding.stego;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.traceit.hiding.util.FeistelPermutation;
import tn.supcom.traceit.hiding.util.KeyStream;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.awt.image.BufferedImage;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * LSB matching (+-1 embedding) steganography in the R, G, B samples of a PNG (C-S3.3,
 * SEC-STEG).
 *
 * <ul>
 *   <li>the message is encrypted with AES-256-GCM BEFORE insertion (random 96-bit IV,
 *       AAD = domain + image size), so the embedded bits look random and any change is
 *       detected; a wrong key or a damaged image gives {@code Optional.empty()};</li>
 *   <li>carrier samples are chosen by a keyed permutation of all samples;</li>
 *   <li>LSB MATCHING, not LSB replacement: when the LSB differs, the sample is moved by
 *       +1 or -1 at random. Plain replacement creates "pairs of values" artefacts that
 *       the chi-square attack detects; matching does not;</li>
 *   <li>rate at most {@value #MAX_BITS_PER_PIXEL} bit per pixel, message at most
 *       {@value #MAX_MESSAGE_BYTES} bytes, cover at least 512 x 512 (SEC-STEG-01/02).</li>
 * </ul>
 * Frame embedded: [length of IV + ciphertext, 4 bytes][IV, 12 bytes][ciphertext + tag].
 * The stego image must be stored as PNG.
 */
@ApplicationScoped
public class LsbMatchingStego {

    public static final double MAX_BITS_PER_PIXEL = 0.10;
    /** SEC-STEG-02: message of at most 4 096 bytes, cover of at least 512 x 512. */
    public static final int MAX_MESSAGE_BYTES = 4096;
    public static final int MIN_COVER_SIDE = 512;
    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final int HEADER = 4;
    private static final String DOMAIN = "traceit/stego/v1|";

    private final SecureRandom random = new SecureRandom();

    /** Largest plaintext, in bytes, that fits in a w x h cover. */
    public static int capacityBytes(int w, int h) {
        long bits = (long) Math.floor(MAX_BITS_PER_PIXEL * w * h);
        long bytes = bits / 8 - HEADER - IV_LENGTH - TAG_BITS / 8;
        return (int) Math.max(0, Math.min(Integer.MAX_VALUE, bytes));
    }

    public BufferedImage embed(BufferedImage cover, byte[] message, byte[] key) {
        Objects.requireNonNull(cover, "cover");
        Objects.requireNonNull(message, "message");
        requireKey(key);
        int w = cover.getWidth();
        int h = cover.getHeight();
        if (w < MIN_COVER_SIDE || h < MIN_COVER_SIDE) {
            throw new IllegalArgumentException("cover smaller than 512 x 512");
        }
        if (message.length > MAX_MESSAGE_BYTES || message.length > capacityBytes(w, h)) {
            throw new IllegalArgumentException("message larger than allowed or than the cover capacity");
        }
        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);
        byte[] ciphertext = crypt(Cipher.ENCRYPT_MODE, key, iv, message, w, h);
        byte[] frame = ByteBuffer.allocate(HEADER + IV_LENGTH + ciphertext.length)
                .putInt(IV_LENGTH + ciphertext.length).put(iv).put(ciphertext).array();

        int[] argb = cover.getRGB(0, 0, w, h, null, 0, w);
        FeistelPermutation positions = new FeistelPermutation(key, "stego/positions", 3L * w * h);
        for (int i = 0; i < frame.length * 8; i++) {
            boolean bit = ((frame[i / 8] >> (7 - i % 8)) & 1) == 1;
            match(argb, positions.apply(i), bit);
        }
        boolean alpha = cover.getColorModel().hasAlpha();
        BufferedImage out = new BufferedImage(w, h, alpha ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        out.setRGB(0, 0, w, h, argb, 0, w);
        return out;
    }

    /** The hidden message, or empty when there is none, the key is wrong or the image changed. */
    public Optional<byte[]> extract(BufferedImage stego, byte[] key) {
        try {
            requireKey(key);
            int w = stego.getWidth();
            int h = stego.getHeight();
            long capacityBits = (long) Math.floor(MAX_BITS_PER_PIXEL * w * h);
            int[] argb = stego.getRGB(0, 0, w, h, null, 0, w);
            FeistelPermutation positions = new FeistelPermutation(key, "stego/positions", 3L * w * h);
            int length = ByteBuffer.wrap(read(argb, positions, 0, HEADER)).getInt();
            if (length < IV_LENGTH + TAG_BITS / 8 || 8L * (HEADER + (long) length) > capacityBits) {
                return Optional.empty();
            }
            byte[] body = read(argb, positions, HEADER * 8, length);
            byte[] iv = Arrays.copyOfRange(body, 0, IV_LENGTH);
            byte[] ciphertext = Arrays.copyOfRange(body, IV_LENGTH, body.length);
            return Optional.of(crypt(Cipher.DECRYPT_MODE, key, iv, ciphertext, w, h));
        } catch (RuntimeException e) {
            return Optional.empty(); // fail-closed, including a bad GCM tag
        }
    }

    private static byte[] read(int[] argb, FeistelPermutation positions, int firstBit, int bytes) {
        byte[] out = new byte[bytes];
        for (int i = 0; i < bytes * 8; i++) {
            long sample = positions.apply(firstBit + i);
            int pixel = (int) (sample / 3);
            int shift = 16 - 8 * (int) (sample % 3);
            if (((argb[pixel] >> shift) & 1) == 1) {
                out[i / 8] |= (byte) (1 << (7 - i % 8));
            }
        }
        return out;
    }

    /** LSB matching: if the LSB is wrong, add or subtract 1 at random (forced at 0 and 255). */
    private void match(int[] argb, long sample, boolean bit) {
        int pixel = (int) (sample / 3);
        int shift = 16 - 8 * (int) (sample % 3);
        int v = (argb[pixel] >> shift) & 0xFF;
        if (((v & 1) == 1) == bit) {
            return;
        }
        if (v == 0) {
            v = 1;
        } else if (v == 255) {
            v = 254;
        } else {
            v += random.nextBoolean() ? 1 : -1;
        }
        argb[pixel] = (argb[pixel] & ~(0xFF << shift)) | (v << shift);
    }

    private static byte[] crypt(int mode, byte[] key, byte[] iv, byte[] input, int w, int h) {
        byte[] encryptionKey = KeyStream.subKey(key, "stego/encryption");
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(encryptionKey, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD((DOMAIN + w + "x" + h).getBytes(StandardCharsets.US_ASCII));
            return cipher.doFinal(input);
        } catch (AEADBadTagException e) {
            throw new IllegalStateException("authentication failed");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM failure", e);
        } finally {
            Arrays.fill(encryptionKey, (byte) 0);
        }
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length < 16) {
            throw new IllegalArgumentException("stego key must have at least 128 bits");
        }
    }
}
