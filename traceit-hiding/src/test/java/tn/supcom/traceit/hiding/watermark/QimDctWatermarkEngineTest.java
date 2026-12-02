package tn.supcom.traceit.hiding.watermark;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Disabled;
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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * C-S2.1 / SEC-MARK-01..03 on a small sample; the full 30 x 10 campaign is traceit-bench.
 * "Blind" = the frozen WatermarkEngine.extract; "flux D" = pHash + Registration with the
 * stored visual as reference.
 */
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
    void roundTripWithSeveralKeysLeavesRoomForTheFingerprint() {
        for (int i = 0; i < IMAGES; i++) {
            for (int k = 0; k < 3; k++) {
                byte[] key = TestImages.key(10 + k);
                BufferedImage img = ENGINE.embed(originals[i], payloads[i], key);
                assertArrayEquals(payloads[i], ENGINE.extract(img, key).orElseThrow());
                double psnr = ImageQuality.psnr(originals[i], img);
                double ssim = ImageQuality.ssim(originals[i], img);
                // SEC-MARK-02 asks 42 dB / 0.98 with watermark AND fingerprint: the
                // watermark alone must stay well above that.
                assertTrue(psnr >= 45, "PSNR " + psnr);
                assertTrue(ssim >= 0.98, "SSIM " + ssim);
            }
        }
    }

    // ------------------------------------------------- blind reading (frozen interface)

    @ParameterizedTest
    @ValueSource(ints = {75, 80, 85, 90})
    void blindReadingSurvivesJpeg(int quality) {
        assertBlind(img -> TestImages.jpegAttack(img, quality));
    }

    @Test
    void blindReadingSurvivesCropOf20PercentAnywhere() {
        assertBlind(img -> TestImages.crop(img, 0.2, 0.5, 0.5));
        assertBlind(img -> TestImages.crop(img, 0.2, 0.0, 0.0));
        assertBlind(img -> TestImages.crop(img, 0.2, 1.0, 0.3));
    }

    @Test
    void blindReadingSurvivesNoise() {
        assertBlind(img -> TestImages.gaussianNoise(img, 2.0, 7));
    }

    // ------------------------------------------- flux D: pHash + registration + gain

    @ParameterizedTest
    @ValueSource(doubles = {0.5, 0.75, 2.0})
    void fluxDSurvivesResize(double factor) {
        assertFluxD(img -> TestImages.resize(img, factor));
    }

    @Test
    void fluxDSurvivesMedianFilterAndJpeg70() {
        assertFluxD(TestImages::median3);
        assertFluxD(img -> TestImages.jpegAttack(img, 70));
    }

    @Test
    void fluxDSurvivesRA01Jpeg70ThenReducedToHalf() {
        // Abuse story RA-01: "visuel en JPEG 70 reduit a 50 % -> proprietaire retrouve".
        assertFluxD(img -> TestImages.resize(TestImages.jpegAttack(img, 70), 0.5));
    }

    @Test
    @Disabled("Known limit of SEC-MARK-01 parameters, see traceit-hiding/README.md section 11: "
            + "after a 50 % reduction, coefficient (2,3) becomes a high frequency that a later JPEG removes")
    void fluxDSurvivesReducedToHalfThenJpeg70() {
        assertFluxD(img -> TestImages.jpegAttack(TestImages.resize(img, 0.5), 70));
    }

    @Test
    void registrationOnlyRescalesWhenTheAspectRatioIsKept() {
        BufferedImage img = marked[0]; // 512 x 512
        BufferedImage cropped = TestImages.crop(img, 0.2, 0.5, 0.2);
        assertEquals(512, Registration.toOriginalSize(TestImages.resize(img, 0.8), 512, 512).getWidth());
        BufferedImage wide = img.getSubimage(0, 0, 512, 300);
        assertSame(wide, Registration.toOriginalSize(wide, 512, 512), "different aspect: a crop, left as is");
        assertSame(img, Registration.toOriginalSize(img, 512, 512));
        assertEquals(512, Registration.toOriginalSize(cropped, 512, 512).getWidth(),
                "a crop that keeps the aspect is rescaled, then read blindly first anyway");
    }

    // ---------------------------------------------------------------- fail-closed

    @Test
    void unmarkedImagesAreUndeterminedEvenWithTheReference() {
        for (int i = 0; i < IMAGES; i++) {
            for (int k = 0; k < 3; k++) {
                assertEquals(Optional.empty(), ENGINE.extract(originals[i], TestImages.key(k)));
            }
            // worst case of flux D: the unmarked image read against its own marked version
            assertEquals(Optional.empty(), Registration.extract(ENGINE, originals[i], marked[i], TestImages.key(i)));
        }
        for (int i = 0; i < 8; i++) {
            BufferedImage clean = TestImages.natural(5000 + i, 512, 384);
            assertEquals(Optional.empty(), ENGINE.extract(clean, TestImages.key(0)));
        }
    }

    @Test
    void theWrongKeyReadsNothing() {
        for (int i = 0; i < IMAGES; i++) {
            assertEquals(Optional.empty(), ENGINE.extract(marked[i], TestImages.key(99)));
            assertEquals(Optional.empty(), Registration.extract(ENGINE, TestImages.resize(marked[i], 0.5), marked[i], TestImages.key(99)));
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
    void embedNeverReturnsAnImageWhoseMarkIsUnreadable() {
        // Fail-closed invariant on extreme images (saturated white, black, hard checkerboard):
        // embed() either returns a readable mark or throws WatermarkException (422), so no
        // certificate can ever be issued for an unmarked image.
        for (int pattern = 0; pattern < 3; pattern++) {
            int[] p = new int[512 * 512];
            for (int i = 0; i < p.length; i++) {
                int x = i % 512;
                int y = i / 512;
                p[i] = switch (pattern) {
                    case 0 -> 0xFFFFFF;
                    case 1 -> 0x000000;
                    default -> ((x / 4 + y / 4) % 2 == 0) ? 0xFFFFFF : 0x000000;
                };
            }
            BufferedImage img = new BufferedImage(512, 512, BufferedImage.TYPE_INT_RGB);
            img.setRGB(0, 0, 512, 512, p, 0, 512);
            try {
                BufferedImage out = ENGINE.embed(img, payloads[0], TestImages.key(0));
                assertArrayEquals(payloads[0], ENGINE.extract(out, TestImages.key(0)).orElseThrow(), "pattern " + pattern);
            } catch (WatermarkException e) {
                assertEquals(422, e.status());
            }
        }
    }

    @Test
    void perceptualHashFindsTheOriginalAfterSignalProcessing() {
        for (int i = 0; i < IMAGES; i++) {
            long h = PerceptualHash.of(marked[i]);
            for (BufferedImage attacked : new BufferedImage[] {
                    TestImages.jpegAttack(marked[i], 70), TestImages.resize(marked[i], 0.5),
                    TestImages.resize(marked[i], 2.0), TestImages.median3(marked[i]),
                    TestImages.gaussianNoise(marked[i], 2, 1), originals[i]}) {
                assertTrue(PerceptualHash.matches(h, PerceptualHash.of(attacked)));
            }
            for (int j = 0; j < IMAGES; j++) {
                if (j != i) {
                    assertTrue(PerceptualHash.distance(h, PerceptualHash.of(marked[j])) > PerceptualHash.MATCH_DISTANCE,
                            "different visuals must not match");
                }
            }
        }
    }

    private static void assertBlind(UnaryOperator<BufferedImage> attack) {
        for (int i = 0; i < IMAGES; i++) {
            Optional<byte[]> read = ENGINE.extract(attack.apply(marked[i]), TestImages.key(i));
            assertTrue(read.isPresent(), "image " + i + ": watermark lost");
            assertArrayEquals(payloads[i], read.get(), "image " + i + ": wrong payload");
        }
    }

    private static void assertFluxD(UnaryOperator<BufferedImage> attack) {
        for (int i = 0; i < IMAGES; i++) {
            Optional<byte[]> read = Registration.extract(ENGINE, attack.apply(marked[i]), marked[i], TestImages.key(i));
            assertTrue(read.isPresent(), "image " + i + ": watermark lost");
            assertArrayEquals(payloads[i], read.get(), "image " + i + ": wrong payload");
        }
    }
}
