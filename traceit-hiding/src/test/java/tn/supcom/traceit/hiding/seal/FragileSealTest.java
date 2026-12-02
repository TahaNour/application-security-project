package tn.supcom.traceit.hiding.seal;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.TestImages;
import tn.supcom.traceit.hiding.quality.ImageQuality;
import tn.supcom.traceit.hiding.watermark.QimDctWatermarkEngine;
import tn.supcom.traceit.hiding.watermark.WatermarkPayload;

import java.awt.image.BufferedImage;
import java.util.SplittableRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** C-S3.2: any change breaks the seal; it never validates by default. */
class FragileSealTest {

    private final FragileSeal seal = new FragileSeal();
    private final byte[] key = TestImages.key(1);

    @Test
    void sealedImageVerifiesAndSurvivesPng() {
        BufferedImage sealed = seal.seal(TestImages.natural(1, 300, 260), key);
        assertTrue(seal.verify(sealed, key));
        assertTrue(seal.verify(TestImages.read(TestImages.png(sealed)), key), "PNG is lossless");
        assertTrue(ImageQuality.psnr(TestImages.natural(1, 300, 260), sealed) > 60);
    }

    @Test
    void changingAnySingleBitBreaksTheSeal() {
        BufferedImage sealed = seal.seal(TestImages.natural(2, 256, 256), key);
        SplittableRandom rnd = new SplittableRandom(5);
        for (int trial = 0; trial < 40; trial++) {
            BufferedImage copy = TestImages.read(TestImages.png(sealed));
            int x = rnd.nextInt(256);
            int y = rnd.nextInt(256);
            int bit = 1 << (rnd.nextInt(3) * 8); // LSB of R, G or B
            copy.setRGB(x, y, copy.getRGB(x, y) ^ bit);
            assertFalse(seal.verify(copy, key), "pixel " + x + "," + y);
        }
    }

    @Test
    void wrongKeyJpegAndUnsealedImagesAreRefused() {
        BufferedImage original = TestImages.natural(3, 256, 256);
        BufferedImage sealed = seal.seal(original, key);
        assertFalse(seal.verify(sealed, TestImages.key(2)));
        assertFalse(seal.verify(TestImages.jpegAttack(sealed, 95), key));
        assertFalse(seal.verify(original, key));
        assertFalse(seal.verify(sealed, new byte[3]), "fail-closed on a bad key");
        assertFalse(seal.verify(null, key), "fail-closed on null");
    }

    @Test
    void robustWatermarkThenSealKeepsBoth() {
        QimDctWatermarkEngine engine = new QimDctWatermarkEngine();
        byte[] payload = WatermarkPayload.of(77);
        byte[] wmKey = TestImages.key(9);
        BufferedImage marked = engine.embed(TestImages.natural(4, 512, 384), payload, wmKey);
        BufferedImage sealed = seal.seal(marked, key);
        assertTrue(seal.verify(sealed, key));
        assertArrayEquals(payload, engine.extract(sealed, wmKey).orElseThrow());
    }
}
