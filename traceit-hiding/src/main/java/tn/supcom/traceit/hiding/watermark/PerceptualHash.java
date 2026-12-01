package tn.supcom.traceit.hiding.watermark;

import java.awt.image.BufferedImage;
import java.util.Arrays;

/**
 * Perceptual hash pHash (cahier des charges: DCT 32x32, 64 bits), computed at import
 * (flux A, step 4) and used to find the candidate originals of a suspect image
 * (flux D, step 2: Hamming distance at most {@value #MATCH_DISTANCE} out of 64), and to
 * spot near-identical submissions to {@code /verify} (SEC-MARK-05, TS-25).
 *
 * Algorithm: BT.601 luminance, area-averaged down to 32x32, orthonormal 2-D DCT, the
 * 8x8 lowest frequencies, one bit per coefficient: 1 when above the median of the 64.
 * It survives recompression, resizing, noise and light filtering; it is NOT a security
 * primitive (it is not keyed and can be forged), only a search index.
 */
public final class PerceptualHash {

    public static final int MATCH_DISTANCE = 12;
    private static final int SIZE = 32;
    private static final int LOW = 8;
    private static final double[][] COS = new double[SIZE][SIZE];

    static {
        for (int k = 0; k < SIZE; k++) {
            double a = k == 0 ? Math.sqrt(1.0 / SIZE) : Math.sqrt(2.0 / SIZE);
            for (int n = 0; n < SIZE; n++) {
                COS[k][n] = a * Math.cos((2 * n + 1) * k * Math.PI / (2 * SIZE));
            }
        }
    }

    private PerceptualHash() { }

    public static long of(BufferedImage img) {
        int w = img.getWidth();
        int h = img.getHeight();
        float[] small = new Resampler(w, h, SIZE, SIZE).apply(QimDctWatermarkEngine.luma(img.getRGB(0, 0, w, h, null, 0, w)));
        double[] low = new double[LOW * LOW];
        for (int u = 0; u < LOW; u++) {
            for (int v = 0; v < LOW; v++) {
                double s = 0;
                for (int r = 0; r < SIZE; r++) {
                    double row = 0;
                    for (int c = 0; c < SIZE; c++) {
                        row += COS[v][c] * small[r * SIZE + c];
                    }
                    s += COS[u][r] * row;
                }
                low[u * LOW + v] = s;
            }
        }
        double[] sorted = low.clone();
        Arrays.sort(sorted);
        double median = (sorted[31] + sorted[32]) / 2;
        long hash = 0;
        for (int i = 0; i < low.length; i++) {
            if (low[i] > median) {
                hash |= 1L << (63 - i);
            }
        }
        return hash;
    }

    public static int distance(long a, long b) {
        return Long.bitCount(a ^ b);
    }

    /** True when {@code b} is a candidate for {@code a} (distance at most 12). */
    public static boolean matches(long a, long b) {
        return distance(a, b) <= MATCH_DISTANCE;
    }
}
