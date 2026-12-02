package tn.supcom.traceit.hiding.stego;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.TestImages;
import tn.supcom.traceit.hiding.quality.ImageQuality;

import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LsbMatchingStegoTest {

    private final LsbMatchingStego stego = new LsbMatchingStego();
    private final byte[] key = TestImages.key(3);
    private final byte[] message = "Copie n°17 remise à l'enquêteur X, campagne 2026-12".getBytes(StandardCharsets.UTF_8);

    @Test
    void roundTripThroughPng() {
        BufferedImage cover = TestImages.natural(1, 512, 512);
        BufferedImage hidden = stego.embed(cover, message, key);
        assertArrayEquals(message, stego.extract(TestImages.read(TestImages.png(hidden)), key).orElseThrow());
        assertTrue(ImageQuality.psnr(cover, hidden) > 55);
    }

    @Test
    void wrongKeyJpegAndCleanImagesGiveNothing() {
        BufferedImage cover = TestImages.natural(2, 512, 512);
        BufferedImage hidden = stego.embed(cover, message, key);
        assertEquals(Optional.empty(), stego.extract(hidden, TestImages.key(4)));
        assertEquals(Optional.empty(), stego.extract(TestImages.jpegAttack(hidden, 95), key));
        assertEquals(Optional.empty(), stego.extract(cover, key));
    }

    @Test
    void capacityAndLimitsOfSecStego02() {
        int capacity = LsbMatchingStego.capacityBytes(512, 512);
        assertEquals((int) (0.10 * 512 * 512) / 8 - 4 - 12 - 16, capacity); // 3 245 bytes at 0.10 bpp
        BufferedImage cover = TestImages.natural(3, 512, 512);
        stego.embed(cover, new byte[capacity], key);
        assertThrows(IllegalArgumentException.class, () -> stego.embed(cover, new byte[capacity + 1], key));
        BufferedImage big = TestImages.natural(5, 1024, 1024);
        stego.embed(big, new byte[LsbMatchingStego.MAX_MESSAGE_BYTES], key);
        assertThrows(IllegalArgumentException.class,
                () -> stego.embed(big, new byte[LsbMatchingStego.MAX_MESSAGE_BYTES + 1], key), "4 096 bytes at most");
        assertThrows(IllegalArgumentException.class,
                () -> stego.embed(TestImages.natural(6, 511, 600), message, key), "cover of 512 x 512 at least");
    }

    @Test
    void lsbMatchingChangesValuesByAtMostOne() {
        BufferedImage cover = TestImages.natural(4, 512, 512);
        BufferedImage hidden = stego.embed(cover, message, key);
        for (int y = 0; y < 512; y++) {
            for (int x = 0; x < 512; x++) {
                int a = cover.getRGB(x, y);
                int b = hidden.getRGB(x, y);
                for (int shift = 0; shift <= 16; shift += 8) {
                    assertTrue(Math.abs(((a >> shift) & 0xFF) - ((b >> shift) & 0xFF)) <= 1);
                }
            }
        }
    }
}
