package tn.supcom.traceit.hiding.watermark;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tn.supcom.traceit.hiding.TestImages;
import tn.supcom.traceit.hiding.quality.ImageQuality;

import java.awt.image.BufferedImage;
import java.util.Arrays;
import java.util.Optional;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** C-S2.1 acceptance tests on a small sample; the full 30 x 10 x 9 campaign is traceit-bench. */
class QimDctWatermarkEngineTest {

    private static final QimDctWatermarkEngine ENGINE = new QimDctWatermarkEngine();
    private static final int IMAGES = 4;
    private static BufferedImage[] originals;
    private static BufferedImage[] marked;
    private static byte[][] payloads;

    @BeforeAll
    static void markSamples() {
        originals = new BufferedImage[IMAGES];
        marked = new BufferedImage[IMAGES];
        payloads = new byte[IMAGES][];
        for (int i = 0; i < IMAGES; i++) {
            originals[i] = TestImages.natural(100 + i, i % 2 == 0 ? 512 : 640, i % 2 == 0 ? 512 : 480);
            payloads[i] = WatermarkPayload.of(0x0000_1234_5678L + 977L * i);
            marked[i] = ENGINE.embed(originals[i], payloads[i], TestImages.key(i));
        }
    }

    @Test
    void roundTripWithSeveralKeysAndAQualityAboveTarget() {
        for (int i = 0; i < IMAGES; i++) {
            for (int k = 0; k < 3; k++) {
                byte[] key = TestImages.key(10 + k);
                BufferedImage img = ENGINE.embed(originals[i], payloads[i], key);
                assertArrayEquals(payloads[i], ENGINE.extract(img, key).orElseThrow());
                double psnr = ImageQuality.psnr(originals[i], img);
                double ssim = ImageQuality.ssim(originals[i], img);
                assertTrue(psnr >= 40, "PSNR " + psnr);
                assertTrue(ssim >= 0.98, "SSIM " + ssim);
            }
        }
    }

    @Test
    void bothLayersAreReadableOnTheMarkedImage() {
        for (int i = 0; i < IMAGES; i++) {
            BufferedImage img = marked[i];
            int w = img.getWidth();
            int h = img.getHeight();
            float[] y = QimDctWatermarkEngine.luma(img.getRGB(0, 0, w, h, null, 0, w));
            byte[] key = TestImages.key(i);
            assertArrayEquals(payloads[i], ENGINE.extractNative(y, w, h,
                    QimDctWatermarkEngine.Layer.nativeLayer(key)).orElseThrow(), "native layer");
            assertArrayEquals(payloads[i], ENGINE.extractCanonical(y, w, h,
                    QimDctWatermarkEngine.Layer.canonical(key)).orElseThrow(), "canonical layer");
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {70, 75})
    void survivesJpeg(int quality) {
        assertSurvives(img -> TestImages.jpegAttack(img, quality));
    }

    @ParameterizedTest
    @ValueSource(doubles = {0.5, 0.75, 2.0})
    void survivesResize(double factor) {
        assertSurvives(img -> TestImages.resize(img, factor));
    }

    @Test
    void survivesCropOf20PercentAnywhere() {
        assertSurvives(img -> TestImages.crop(img, 0.2, 0.5, 0.5));
        assertSurvives(img -> TestImages.crop(img, 0.2, 0.0, 0.0));
        assertSurvives(img -> TestImages.crop(img, 0.2, 1.0, 0.3));
    }

    @Test
    void survivesNoiseAndMedianFilter() {
        assertSurvives(img -> TestImages.gaussianNoise(img, 2.0, 7));
        assertSurvives(TestImages::median3);
    }

    @Test
    void survivesTheVerticalFlowRecompression() {
        // Step 8 of the vertical flow: the stored copy is recompressed in JPEG 75.
        assertSurvives(img -> TestImages.jpegAttack(TestImages.resize(img, 0.75), 75));
    }

    @Test
    void unmarkedImagesAreUndetermined() {
        for (int i = 0; i < 12; i++) {
            BufferedImage clean = TestImages.natural(5000 + i, 512, 384);
            for (int k = 0; k < 3; k++) {
                assertEquals(Optional.empty(), ENGINE.extract(clean, TestImages.key(k)));
            }
        }
    }

    @Test
    void theWrongKeyReadsNothing() {
        for (int i = 0; i < IMAGES; i++) {
            assertEquals(Optional.empty(), ENGINE.extract(marked[i], TestImages.key(99)));
        }
    }

    @Test
    void onlyCrcProtectedPayloadsAreAccepted() {
        byte[] forged = payloads[0].clone();
        forged[7] ^= 1;
        assertThrows(IllegalArgumentException.class, () -> ENGINE.embed(originals[0], forged, TestImages.key(0)));
        assertThrows(IllegalArgumentException.class, () -> ENGINE.embed(originals[0], new byte[7], TestImages.key(0)));
        assertThrows(IllegalArgumentException.class, () -> ENGINE.embed(originals[0], payloads[0], new byte[8]));
    }

    @Test
    void theInputImageIsNotModified() {
        BufferedImage img = TestImages.natural(42, 320, 320);
        int[] before = img.getRGB(0, 0, 320, 320, null, 0, 320);
        ENGINE.embed(img, payloads[0], TestImages.key(0));
        assertTrue(Arrays.equals(before, img.getRGB(0, 0, 320, 320, null, 0, 320)));
    }

    @Test
    void evenASaturatedWhiteImageCarriesAReadableMark() {
        // Clamping at 255 removes the positive half of each change; the second pass
        // compensates with darker pixels only. The self-check in embed() would throw
        // WatermarkException if the payload could not be read back.
        BufferedImage white = new BufferedImage(512, 512, BufferedImage.TYPE_INT_RGB);
        int[] p = new int[512 * 512];
        Arrays.fill(p, 0xFFFFFF);
        white.setRGB(0, 0, 512, 512, p, 0, 512);
        BufferedImage img = ENGINE.embed(white, payloads[0], TestImages.key(0));
        assertArrayEquals(payloads[0], ENGINE.extract(img, TestImages.key(0)).orElseThrow());
        assertTrue(ImageQuality.psnr(white, img) >= 40);
    }

    private static void assertSurvives(UnaryOperator<BufferedImage> attack) {
        for (int i = 0; i < IMAGES; i++) {
            Optional<byte[]> read = ENGINE.extract(attack.apply(marked[i]), TestImages.key(i));
            assertTrue(read.isPresent(), "image " + i + ": watermark lost");
            assertArrayEquals(payloads[i], read.get(), "image " + i + ": wrong payload");
        }
    }
}
