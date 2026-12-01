package tn.supcom.traceit.hiding;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.util.FeistelPermutation;
import tn.supcom.traceit.hiding.util.KeyStream;

import java.util.Arrays;
import java.util.BitSet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UtilTest {

    @Test
    void keyStreamIsDeterministicAndDomainSeparated() {
        byte[] key = TestImages.key(1);
        assertArrayEquals(new KeyStream(key, "a").permutation(500), new KeyStream(key, "a").permutation(500));
        assertFalse(Arrays.equals(new KeyStream(key, "a").permutation(500), new KeyStream(key, "b").permutation(500)));
        assertFalse(Arrays.equals(KeyStream.subKey(key, "x"), KeyStream.subKey(TestImages.key(2), "x")));
        assertThrows(IllegalArgumentException.class, () -> new KeyStream(new byte[8], "short"));
    }

    @Test
    void subKeyIsHkdfSha256() throws Exception {
        byte[] key = TestImages.key(7);
        // RFC 5869 by hand: PRK = HMAC(salt = 32 zero bytes, IKM); OKM = HMAC(PRK, info || 0x01)
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(key);
        mac.init(new javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"));
        mac.update("traceit/seal/mac".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        mac.update((byte) 1);
        assertArrayEquals(mac.doFinal(), KeyStream.subKey(key, "seal/mac"));
    }

    @Test
    void fisherYatesProducesAPermutation() {
        int[] p = new KeyStream(TestImages.key(3), "p").permutation(1000);
        int[] sorted = p.clone();
        Arrays.sort(sorted);
        for (int i = 0; i < sorted.length; i++) {
            assertEquals(i, sorted[i]);
        }
    }

    @Test
    void feistelIsABijectionOnArbitraryDomains() {
        for (long n : new long[] {2, 3, 1000, 4097, 3 * 300 * 257}) {
            FeistelPermutation f = new FeistelPermutation(TestImages.key(4), "t", n);
            BitSet seen = new BitSet((int) n);
            for (long i = 0; i < n; i++) {
                long v = f.apply(i);
                assertTrue(v >= 0 && v < n);
                assertFalse(seen.get((int) v), "duplicate for n=" + n);
                seen.set((int) v);
            }
        }
    }
}
