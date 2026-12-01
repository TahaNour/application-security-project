package tn.supcom.traceit.hiding.watermark;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.TestImages;

import java.nio.charset.StandardCharsets;
import java.util.OptionalLong;
import java.util.SplittableRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CRC-16, BCH(127,64), payload format, DCT and the Koch-Zhao warm-up. */
class CodingTest {

    @Test
    void crc16CheckValue() {
        byte[] data = "123456789".getBytes(StandardCharsets.US_ASCII);
        assertEquals(0x29B1, Crc16.compute(data, 0, data.length));
    }

    @Test
    void bchGeneratorHasDegree63AndDividesXPower127MinusOne() {
        boolean[] g = Bch127.generator();
        assertEquals(64, g.length);
        assertTrue(g[0] && g[63]);
        // x^127 + 1 mod g(x) must be 0: divide by hand
        boolean[] r = new boolean[128];
        r[0] = true;
        r[127] = true;
        for (int d = 127; d >= 63; d--) {
            if (r[d]) {
                for (int k = 0; k <= 63; k++) {
                    r[d - 63 + k] ^= g[k];
                }
            }
        }
        for (boolean bit : r) {
            assertFalse(bit);
        }
    }

    @Test
    void bchCorrectsUpToTenErrors() {
        SplittableRandom rnd = new SplittableRandom(1);
        for (int trial = 0; trial < 300; trial++) {
            long message = rnd.nextLong();
            boolean[] word = Bch127.encode(message);
            int errors = trial % (Bch127.T + 1);
            for (int position : rnd.ints(0, Bch127.N).distinct().limit(errors).toArray()) {
                word[position] = !word[position];
            }
            assertEquals(OptionalLong.of(message), Bch127.decode(word), "errors: " + errors);
        }
    }

    @Test
    void bchNeverCrashesOnRandomWords() {
        SplittableRandom rnd = new SplittableRandom(2);
        int decoded = 0;
        for (int trial = 0; trial < 2000; trial++) {
            boolean[] word = new boolean[Bch127.N];
            for (int i = 0; i < word.length; i++) {
                word[i] = rnd.nextBoolean();
            }
            if (Bch127.decode(word).isPresent()) {
                decoded++;
            }
        }
        // P(random word within distance 10 of a codeword) is about 2^-15.
        assertTrue(decoded <= 2, "random words decoded: " + decoded);
    }

    @Test
    void payloadFormat() {
        byte[] p = WatermarkPayload.of(0xABCDEF012345L);
        assertEquals(8, p.length);
        assertTrue(WatermarkPayload.isValid(p));
        assertEquals(0xABCDEF012345L, WatermarkPayload.workId(p));
        assertArrayEquals(p, WatermarkPayload.fromLong(WatermarkPayload.toLong(p)));
        p[0] ^= 1;
        assertFalse(WatermarkPayload.isValid(p));
        assertThrows(IllegalArgumentException.class, () -> WatermarkPayload.of(1L << 48));
        assertThrows(IllegalArgumentException.class, () -> WatermarkPayload.of(-1));
    }

    @Test
    void dctIsOrthonormal() {
        SplittableRandom rnd = new SplittableRandom(3);
        double[] block = new double[64];
        for (int i = 0; i < 64; i++) {
            block[i] = rnd.nextInt(256);
        }
        double[] coefficients = new double[64];
        double[] back = new double[64];
        Dct8.forward(block, coefficients);
        Dct8.inverse(coefficients, back);
        double energyPixels = 0;
        double energyCoefficients = 0;
        for (int i = 0; i < 64; i++) {
            assertEquals(block[i], back[i], 1e-9);
            energyPixels += block[i] * block[i];
            energyCoefficients += coefficients[i] * coefficients[i];
        }
        assertEquals(energyPixels, energyCoefficients, 1e-6); // Parseval
    }

    @Test
    void kochZhaoRoundTrip() {
        boolean[] bits = new boolean[64];
        SplittableRandom rnd = new SplittableRandom(4);
        for (int i = 0; i < bits.length; i++) {
            bits[i] = rnd.nextBoolean();
        }
        var marked = KochZhaoWatermark.embed(TestImages.natural(9, 256, 256), bits, 12);
        assertArrayEquals(bits, KochZhaoWatermark.extract(marked, 64));
    }
}
