package tn.supcom.traceit.hiding.watermark;

import java.awt.image.BufferedImage;
import java.util.Optional;

/**
 * Registration on the original (flux D, step 3; TS-12; component {@code Registration} of
 * the conception).
 *
 * The stored (marked) visual is found first by pHash ({@link PerceptualHash}, Hamming
 * distance at most 12). Two readings are then tried, the first one whose watermark
 * decodes (BCH + CRC) wins:
 * <ol>
 *   <li>blind reading of the suspect as it is: covers JPEG, noise and CROPPING, whose
 *       grid and tile offsets the engine finds by itself;</li>
 *   <li>the suspect resampled to the size of the reference when its aspect ratio is the
 *       same (within 2 %), then read with gain compensation: covers RESIZING, the median
 *       filter and strong JPEG.</li>
 * </ol>
 * Two attempts double a probability of false detection that is below 10^-6, and the
 * answer stays fail-closed.
 */
public final class Registration {

    static final double ASPECT_TOLERANCE = 0.02;

    private Registration() { }

    /**
     * Full flux D reading, with the stored (marked) visual found by pHash as reference:
     * blind reading of the suspect as it is (JPEG, noise, crop), then the suspect brought
     * back to the reference size and read with gain compensation
     * ({@link QimDctWatermarkEngine#extractInformed}: resize, median filter, strong JPEG).
     */
    public static Optional<byte[]> extract(QimDctWatermarkEngine engine, BufferedImage suspect,
                                           BufferedImage reference, byte[] key) {
        Optional<byte[]> asIs = engine.extract(suspect, key);
        if (asIs.isPresent()) {
            return asIs;
        }
        BufferedImage registered = toOriginalSize(suspect, reference.getWidth(), reference.getHeight());
        if (registered.getWidth() != reference.getWidth() || registered.getHeight() != reference.getHeight()) {
            return Optional.empty(); // different aspect ratio and not readable blindly
        }
        return engine.extractInformed(registered, reference, key);
    }

    /**
     * The suspect resampled to the original size when only the scale differs; the suspect
     * itself otherwise (same size, or a different aspect ratio, which means a crop).
     */
    public static BufferedImage toOriginalSize(BufferedImage suspect, int originalWidth, int originalHeight) {
        int w = suspect.getWidth();
        int h = suspect.getHeight();
        if (w == originalWidth && h == originalHeight) {
            return suspect;
        }
        double aspect = (double) w / h;
        double originalAspect = (double) originalWidth / originalHeight;
        if (Math.abs(aspect - originalAspect) / originalAspect > ASPECT_TOLERANCE) {
            return suspect;
        }
        return resample(suspect, originalWidth, originalHeight);
    }

    /** Area-averaging (down) or bilinear (up) resampling of R, G and B. */
    static BufferedImage resample(BufferedImage src, int outW, int outH) {
        int w = src.getWidth();
        int h = src.getHeight();
        int[] argb = src.getRGB(0, 0, w, h, null, 0, w);
        Resampler resampler = new Resampler(w, h, outW, outH);
        float[][] out = new float[3][];
        float[] plane = new float[w * h];
        for (int channel = 0; channel < 3; channel++) {
            int shift = 16 - 8 * channel;
            for (int i = 0; i < plane.length; i++) {
                plane[i] = (argb[i] >> shift) & 0xFF;
            }
            out[channel] = resampler.apply(plane);
        }
        int[] pixels = new int[outW * outH];
        for (int i = 0; i < pixels.length; i++) {
            pixels[i] = 0xFF000000 | (clamp(out[0][i]) << 16) | (clamp(out[1][i]) << 8) | clamp(out[2][i]);
        }
        BufferedImage result = new BufferedImage(outW, outH, BufferedImage.TYPE_INT_RGB);
        result.setRGB(0, 0, outW, outH, pixels, 0, outW);
        return result;
    }

    private static int clamp(float v) {
        return Math.max(0, Math.min(255, Math.round(v)));
    }
}
