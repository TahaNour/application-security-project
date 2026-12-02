package tn.supcom.traceit.hiding.util;

import javax.crypto.KDF;
import javax.crypto.Mac;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Deterministic keyed pseudo-random stream: HMAC-SHA256(key, label || counter), i.e.
 * HMAC in counter mode (HMAC-SHA256 is in the allowed list of SEC-CRYP-01).
 *
 * The same (key, label) always gives the same stream, which is what the embedder and the
 * blind extractor need to agree on the block permutation. Without the key the stream is
 * unpredictable (HMAC is a PRF). {@code java.util.Random} is never used for anything keyed.
 */
public final class KeyStream {

    private static final String HMAC = "HmacSHA256";

    private final Mac mac;
    private final byte[] label;
    private long counter;
    private byte[] block = new byte[0];
    private int offset;

    public KeyStream(byte[] key, String label) {
        if (key == null || key.length < 16) {
            throw new IllegalArgumentException("key must have at least 128 bits");
        }
        try {
            this.mac = Mac.getInstance(HMAC);
            this.mac.init(new SecretKeySpec(key, HMAC));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
        this.label = label.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Independent 256-bit sub-key for one purpose: HKDF-SHA256 (RFC 5869) with the JDK 25
     * {@code javax.crypto.KDF} API, as fixed by the cahier des charges (SEC-CRYP-04).
     */
    public static byte[] subKey(byte[] key, String label) {
        if (key == null || key.length < 16) {
            throw new IllegalArgumentException("key must have at least 128 bits");
        }
        try {
            KDF hkdf = KDF.getInstance("HKDF-SHA256");
            return hkdf.deriveData(HKDFParameterSpec.ofExtract()
                    .addIKM(key)
                    .thenExpand(("traceit/" + label).getBytes(StandardCharsets.UTF_8), 32));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HKDF-SHA256 is not available", e);
        }
    }

    public void nextBytes(byte[] out) {
        for (int i = 0; i < out.length; i++) {
            if (offset == block.length) {
                refill();
            }
            out[i] = block[offset++];
        }
    }

    public int nextInt() {
        byte[] b = new byte[4];
        nextBytes(b);
        return ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16) | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
    }

    public long nextLong() {
        return ((long) nextInt() << 32) | (nextInt() & 0xFFFF_FFFFL);
    }

    public boolean nextBoolean() {
        return (nextInt() & 1) == 1;
    }

    /** Uniform in [0, bound), without modulo bias (rejection sampling). */
    public int nextInt(int bound) {
        if (bound <= 0) {
            throw new IllegalArgumentException("bound must be positive");
        }
        long limit = (1L << 32) - ((1L << 32) % bound);
        long r;
        do {
            r = nextInt() & 0xFFFF_FFFFL;
        } while (r >= limit);
        return (int) (r % bound);
    }

    /** Fisher-Yates shuffle of 0..n-1 driven by this stream. */
    public int[] permutation(int n) {
        int[] p = new int[n];
        for (int i = 0; i < n; i++) {
            p[i] = i;
        }
        for (int i = n - 1; i > 0; i--) {
            int j = nextInt(i + 1);
            int t = p[i];
            p[i] = p[j];
            p[j] = t;
        }
        return p;
    }

    private void refill() {
        mac.update(label);
        mac.update((byte) 0);
        long c = counter++;
        for (int i = 7; i >= 0; i--) {
            mac.update((byte) (c >>> (8 * i)));
        }
        if (block.length > 0) {
            Arrays.fill(block, (byte) 0);
        }
        block = mac.doFinal();
        offset = 0;
    }
}
