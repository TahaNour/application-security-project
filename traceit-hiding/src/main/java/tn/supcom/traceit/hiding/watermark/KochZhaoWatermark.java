package tn.supcom.traceit.hiding.watermark;

import java.awt.image.BufferedImage;

/**
 * Warm-up from the course (C-S2.1): Koch and Zhao's DCT watermark, kept as a teaching
 * reference and compared with QIM in the module README. It is NOT used in production.
 *
 * One bit per 8x8 luminance block, carried by the order of two mid-frequency
 * coefficients with the same JPEG quantisation step (22): a = |C(4,1)|, b = |C(3,2)|.
 * Bit 1 forces a - b >= k, bit 0 forces b - a >= k. Extraction compares a and b and
 * takes a majority vote over the repetitions of each bit.
 */
public final class KochZhaoWatermark {

    private static final int P = 4 * 8 + 1; // (4,1)
    private static final int Q = 3 * 8 + 2; // (3,2)

    private KochZhaoWatermark() { }

    public static BufferedImage embed(BufferedImage src, boolean[] bits, double strength) {
        int w = src.getWidth();
        int h = src.getHeight();
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        int[] argb = src.getRGB(0, 0, w, h, null, 0, w);
        double[] block = new double[64];
        double[] coefficients = new double[64];
        double[] modified = new double[64];
        int index = 0;
        for (int by = 0; by + 8 <= h; by += 8) {
            for (int bx = 0; bx + 8 <= w; bx += 8) {
                boolean bit = bits[index++ % bits.length];
                for (int r = 0; r < 8; r++) {
                    for (int c = 0; c < 8; c++) {
                        block[r * 8 + c] = luma(argb[(by + r) * w + bx + c]);
                    }
                }
                Dct8.forward(block, coefficients);
                double a = Math.abs(coefficients[P]);
                double b = Math.abs(coefficients[Q]);
                double mean = (a + b) / 2;
                if (bit && a - b < strength) {
                    a = mean + strength / 2;
                    b = Math.max(0, mean - strength / 2);
                } else if (!bit && b - a < strength) {
                    b = mean + strength / 2;
                    a = Math.max(0, mean - strength / 2);
                } else {
                    continue;
                }
                System.arraycopy(coefficients, 0, modified, 0, 64);
                modified[P] = Math.copySign(a, coefficients[P]);
                modified[Q] = Math.copySign(b, coefficients[Q]);
                double[] delta = new double[64];
                for (int k = 0; k < 64; k++) {
                    delta[k] = modified[k] - coefficients[k];
                }
                double[] pixelDelta = new double[64];
                Dct8.inverse(delta, pixelDelta);
                for (int r = 0; r < 8; r++) {
                    for (int c = 0; c < 8; c++) {
                        int i = (by + r) * w + bx + c;
                        argb[i] = addLuma(argb[i], pixelDelta[r * 8 + c]);
                    }
                }
            }
        }
        out.setRGB(0, 0, w, h, argb, 0, w);
        return out;
    }

    public static boolean[] extract(BufferedImage img, int bitCount) {
        int w = img.getWidth();
        int h = img.getHeight();
        int[] argb = img.getRGB(0, 0, w, h, null, 0, w);
        int[] votes = new int[bitCount];
        double[] block = new double[64];
        double[] coefficients = new double[64];
        int index = 0;
        for (int by = 0; by + 8 <= h; by += 8) {
            for (int bx = 0; bx + 8 <= w; bx += 8) {
                for (int r = 0; r < 8; r++) {
                    for (int c = 0; c < 8; c++) {
                        block[r * 8 + c] = luma(argb[(by + r) * w + bx + c]);
                    }
                }
                Dct8.forward(block, coefficients);
                votes[index++ % bitCount] += Math.abs(coefficients[P]) > Math.abs(coefficients[Q]) ? 1 : -1;
            }
        }
        boolean[] bits = new boolean[bitCount];
        for (int i = 0; i < bitCount; i++) {
            bits[i] = votes[i] > 0;
        }
        return bits;
    }

    static double luma(int p) {
        return 0.299 * ((p >> 16) & 0xFF) + 0.587 * ((p >> 8) & 0xFF) + 0.114 * (p & 0xFF);
    }

    /** Adds the same variation to R, G and B: Y changes by d, chrominance does not. */
    static int addLuma(int p, double d) {
        int r = clamp((int) Math.round(((p >> 16) & 0xFF) + d));
        int g = clamp((int) Math.round(((p >> 8) & 0xFF) + d));
        int b = clamp((int) Math.round((p & 0xFF) + d));
        return (p & 0xFF000000) | (r << 16) | (g << 8) | b;
    }

    static int clamp(int v) {
        return v < 0 ? 0 : Math.min(255, v);
    }
}
