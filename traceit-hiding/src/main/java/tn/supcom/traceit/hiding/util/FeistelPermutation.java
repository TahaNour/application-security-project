package tn.supcom.traceit.hiding.util;

/**
 * Keyed permutation of [0, n) without any table (a small format-preserving cipher):
 * a balanced 4-round Feistel network on 2h bits, with cycle walking until the result
 * falls in [0, n).
 *
 * Used to choose which samples carry the fragile seal or the hidden message: the i-th
 * carrier is {@code apply(i)}, all carriers are distinct, and the memory cost is O(1)
 * even for a 4096 x 4096 image. The round function is a fast 64-bit mixer keyed by
 * HMAC-derived round keys; the secrecy of the message itself relies on AES-GCM, the
 * permutation only spreads it.
 */
public final class FeistelPermutation {

    private static final int ROUNDS = 4;

    private final long n;
    private final int halfBits;
    private final long halfMask;
    private final long[] roundKeys = new long[ROUNDS];

    public FeistelPermutation(byte[] key, String label, long n) {
        if (n < 2) {
            throw new IllegalArgumentException("domain too small");
        }
        this.n = n;
        int bits = 64 - Long.numberOfLeadingZeros(n - 1);
        this.halfBits = Math.max(1, (bits + 1) / 2);
        this.halfMask = (1L << halfBits) - 1;
        KeyStream stream = new KeyStream(key, "feistel/" + label);
        for (int i = 0; i < ROUNDS; i++) {
            roundKeys[i] = stream.nextLong();
        }
    }

    public long size() {
        return n;
    }

    /** Image of {@code x} in [0, n). */
    public long apply(long x) {
        if (x < 0 || x >= n) {
            throw new IndexOutOfBoundsException("x outside the domain");
        }
        long y = x;
        do {
            y = encrypt(y); // cycle walking: stays a permutation of [0, n)
        } while (y >= n);
        return y;
    }

    private long encrypt(long x) {
        long left = (x >>> halfBits) & halfMask;
        long right = x & halfMask;
        for (int i = 0; i < ROUNDS; i++) {
            long next = left ^ (mix(right ^ roundKeys[i]) & halfMask);
            left = right;
            right = next;
        }
        return (left << halfBits) | right;
    }

    /** SplitMix64 finaliser. */
    private static long mix(long z) {
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }
}
