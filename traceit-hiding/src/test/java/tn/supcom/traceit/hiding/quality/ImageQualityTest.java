package tn.supcom.traceit.hiding.quality;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.TestImages;

import java.awt.image.BufferedImage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ImageQualityTest {

    @Test
    void identicalImages() {
        BufferedImage img = TestImages.natural(1, 128, 128);
        assertEquals(Double.POSITIVE_INFINITY, ImageQuality.psnr(img, img));
        assertEquals(1.0, ImageQuality.ssim(img, img), 1e-12);
    }

    @Test
    void psnrMatchesTheFormula() {
        BufferedImage a = new BufferedImage(64, 64, BufferedImage.TYPE_INT_RGB);
        BufferedImage b = new BufferedImage(64, 64, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < 64; y++) {
            for (int x = 0; x < 64; x++) {
                a.setRGB(x, y, 0x808080);
                b.setRGB(x, y, 0x828080); // red + 2 on every pixel: MSE = 4 / 3
            }
        }
        assertEquals(4.0 / 3, ImageQuality.mse(a, b), 1e-12);
        assertEquals(10 * Math.log10(255.0 * 255 / (4.0 / 3)), ImageQuality.psnr(a, b), 1e-9);
    }

    @Test
    void ssimDropsWithNoise() {
        BufferedImage img = TestImages.natural(2, 256, 256);
        double light = ImageQuality.ssim(img, TestImages.gaussianNoise(img, 2, 1));
        double heavy = ImageQuality.ssim(img, TestImages.gaussianNoise(img, 20, 1));
        assertTrue(light > heavy);
        assertTrue(heavy < 0.9);
    }

    @Test
    void sizesMustMatch() {
        assertThrows(IllegalArgumentException.class, () -> ImageQuality.psnr(
                new BufferedImage(8, 8, BufferedImage.TYPE_INT_RGB), new BufferedImage(8, 9, BufferedImage.TYPE_INT_RGB)));
    }
}
