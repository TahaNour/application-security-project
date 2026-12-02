package tn.supcom.traceit.hiding.seal;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.traceit.hiding.util.FeistelPermutation;
import tn.supcom.traceit.hiding.util.KeyStream;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/**
 * Fragile LSB seal, fail-closed (C-S3.2, SEC-INTG).
 *
 * <p>A 256-bit tag is written in the least significant bits of 256 colour samples chosen
 * by the key (keyed Feistel permutation over all R, G, B samples). The tag is
 * HMAC-SHA256(K_st, width || height || every pixel byte), computed with the 256 carrier
 * LSBs set to zero. Consequences:
 * <ul>
 *   <li>changing ANY bit of ANY pixel (even a non-carrier LSB, or the alpha channel)
 *       changes the HMAC: the seal breaks;</li>
 *   <li>without the key nobody can recompute the tag nor find the carriers. This is
 *       stronger than the plain SHA-256 of the roadmap, which anyone could recompute.</li>
 *   <li>only 256 LSBs change, so the robust watermark and the quality are untouched.</li>
 * </ul>
 * The seal is applied AFTER the robust watermark (the robust embedding would destroy it)
 * and the image must then be stored as PNG: JPEG would destroy the LSBs.
 * {@link #verify} never succeeds by default: any doubt or exception gives {@code false}.
 */
@ApplicationScoped
public class FragileSeal {

    static final int TAG_BITS = 256;
    private static final String HMAC = "HmacSHA256";
    private static final byte[] DOMAIN = "traceit/seal/v1".getBytes(StandardCharsets.US_ASCII);

    /** Returns a sealed copy; the input image is not modified. */
    public BufferedImage seal(BufferedImage image, byte[] key) {
        Objects.requireNonNull(image, "image");
        requireKey(key);
        int w = image.getWidth();
        int h = image.getHeight();
        requireSize(w, h);
        boolean alpha = image.getColorModel().hasAlpha();
        int[] argb = image.getRGB(0, 0, w, h, null, 0, w);
        long[] carriers = carriers(key, w, h);
        byte[] tag = tag(argb, w, h, alpha, carriers, key);
        for (int i = 0; i < TAG_BITS; i++) {
            boolean bit = ((tag[i / 8] >> (7 - i % 8)) & 1) == 1;
            setLsb(argb, carriers[i], bit);
        }
        BufferedImage out = new BufferedImage(w, h, alpha ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        out.setRGB(0, 0, w, h, argb, 0, w);
        return out;
    }

    /** True only when the seal is present and every pixel is unchanged. */
    public boolean verify(BufferedImage image, byte[] key) {
        try {
            requireKey(key);
            int w = image.getWidth();
            int h = image.getHeight();
            requireSize(w, h);
            boolean alpha = image.getColorModel().hasAlpha();
            int[] argb = image.getRGB(0, 0, w, h, null, 0, w);
            long[] carriers = carriers(key, w, h);
            byte[] expected = tag(argb, w, h, alpha, carriers, key);
            byte[] found = new byte[TAG_BITS / 8];
            for (int i = 0; i < TAG_BITS; i++) {
                if (getLsb(argb, carriers[i])) {
                    found[i / 8] |= (byte) (1 << (7 - i % 8));
                }
            }
            return MessageDigest.isEqual(expected, found);
        } catch (RuntimeException e) {
            return false; // fail-closed
        }
    }

    /** Carrier sample indices: sample s is channel (s % 3) of pixel (s / 3). */
    private static long[] carriers(byte[] key, int w, int h) {
        FeistelPermutation permutation = new FeistelPermutation(key, "seal/positions", 3L * w * h);
        long[] carriers = new long[TAG_BITS];
        for (int i = 0; i < TAG_BITS; i++) {
            carriers[i] = permutation.apply(i);
        }
        return carriers;
    }

    private static byte[] tag(int[] argb, int w, int h, boolean alpha, long[] carriers, byte[] key) {
        long[] sorted = carriers.clone();
        Arrays.sort(sorted);
        byte[] macKey = KeyStream.subKey(key, "seal/mac");
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(macKey, HMAC));
            mac.update(DOMAIN);
            mac.update(intBytes(w));
            mac.update(intBytes(h));
            mac.update((byte) (alpha ? 1 : 0));
            byte[] row = new byte[w * 4];
            int next = 0;
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    int p = argb[y * w + x];
                    int o = x * 4;
                    row[o] = alpha ? (byte) (p >>> 24) : 0;
                    row[o + 1] = (byte) (p >> 16);
                    row[o + 2] = (byte) (p >> 8);
                    row[o + 3] = (byte) p;
                    long firstSample = 3L * (y * (long) w + x);
                    while (next < sorted.length && sorted[next] < firstSample + 3) {
                        int channel = (int) (sorted[next] - firstSample); // 0 = R, 1 = G, 2 = B
                        row[o + 1 + channel] &= (byte) 0xFE;
                        next++;
                    }
                }
                mac.update(row);
            }
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        } finally {
            Arrays.fill(macKey, (byte) 0);
        }
    }

    private static void setLsb(int[] argb, long sample, boolean bit) {
        int pixel = (int) (sample / 3);
        int shift = 16 - 8 * (int) (sample % 3);
        int v = (argb[pixel] >> shift) & 0xFF;
        v = (v & 0xFE) | (bit ? 1 : 0);
        argb[pixel] = (argb[pixel] & ~(0xFF << shift)) | (v << shift);
    }

    private static boolean getLsb(int[] argb, long sample) {
        int pixel = (int) (sample / 3);
        int shift = 16 - 8 * (int) (sample % 3);
        return ((argb[pixel] >> shift) & 1) == 1;
    }

    private static byte[] intBytes(int v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length < 16) {
            throw new IllegalArgumentException("seal key must have at least 128 bits");
        }
    }

    private static void requireSize(int w, int h) {
        if (w < 16 || h < 16) {
            throw new IllegalArgumentException("image too small to be sealed");
        }
    }
}
