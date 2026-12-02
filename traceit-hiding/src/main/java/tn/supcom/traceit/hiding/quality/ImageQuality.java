package tn.supcom.traceit.hiding.quality;

import java.awt.image.BufferedImage;

/**
 * Objective image quality (C-S1.3), reused by the bench (traceit-bench).
 *
 * <ul>
 *   <li>PSNR = 10 log10(255^2 / MSE), the MSE being taken over the R, G and B channels.
 *       Target: at least 40 dB after watermarking (specification: 42 dB with watermark
 *       and fingerprint).</li>
 *   <li>SSIM (Wang et al. 2004) on the BT.601 luminance, 8x8 windows with a stride of 4,
 *       C1 = (0.01 L)^2, C2 = (0.03 L)^2. Target: at least 0.98.</li>
 * </ul>
 */
public final class ImageQuality {

    private static final double MAX = 255.0;
    private static final int WINDOW = 8;
    private static final int STRIDE = 4;
    private static final double C1 = (0.01 * MAX) * (0.01 * MAX);
    private static final double C2 = (0.03 * MAX) * (0.03 * MAX);

    private ImageQuality() { }

    /** Mean squared error over R, G and B. */
    public static double mse(BufferedImage a, BufferedImage b) {
        requireSameSize(a, b);
        int w = a.getWidth();
        int h = a.getHeight();
        int[] ra = new int[w];
        int[] rb = new int[w];
        double sum = 0;
        for (int y = 0; y < h; y++) {
            a.getRGB(0, y, w, 1, ra, 0, w);
            b.getRGB(0, y, w, 1, rb, 0, w);
            for (int x = 0; x < w; x++) {
                for (int shift = 0; shift <= 16; shift += 8) {
                    int d = ((ra[x] >> shift) & 0xFF) - ((rb[x] >> shift) & 0xFF);
                    sum += d * d;
                }
            }
        }
        return sum / (3.0 * w * h);
    }

    /** PSNR in dB; {@code Double.POSITIVE_INFINITY} for identical images. */
    public static double psnr(BufferedImage a, BufferedImage b) {
        double mse = mse(a, b);
        return mse == 0 ? Double.POSITIVE_INFINITY : 10 * Math.log10(MAX * MAX / mse);
    }

    /** Mean SSIM on the luminance, between -1 and 1 (1 for identical images). */
    public static double ssim(BufferedImage a, BufferedImage b) {
        requireSameSize(a, b);
        int w = a.getWidth();
        int h = a.getHeight();
        double[] ya = luminance(a);
        double[] yb = luminance(b);
        double total = 0;
        int windows = 0;
        int n = WINDOW * WINDOW;
        for (int y0 = 0; y0 + WINDOW <= h; y0 += STRIDE) {
            for (int x0 = 0; x0 + WINDOW <= w; x0 += STRIDE) {
                double sa = 0, sb = 0, saa = 0, sbb = 0, sab = 0;
                for (int y = y0; y < y0 + WINDOW; y++) {
                    for (int x = x0; x < x0 + WINDOW; x++) {
                        double va = ya[y * w + x];
                        double vb = yb[y * w + x];
                        sa += va;
                        sb += vb;
                        saa += va * va;
                        sbb += vb * vb;
                        sab += va * vb;
                    }
                }
                double ma = sa / n;
                double mb = sb / n;
                double varA = saa / n - ma * ma;
                double varB = sbb / n - mb * mb;
                double cov = sab / n - ma * mb;
                total += ((2 * ma * mb + C1) * (2 * cov + C2))
                        / ((ma * ma + mb * mb + C1) * (varA + varB + C2));
                windows++;
            }
        }
        return windows == 0 ? 1.0 : total / windows;
    }

    private static double[] luminance(BufferedImage img) {
        int w = img.getWidth();
        int h = img.getHeight();
        double[] y = new double[w * h];
        int[] row = new int[w];
        for (int j = 0; j < h; j++) {
            img.getRGB(0, j, w, 1, row, 0, w);
            for (int i = 0; i < w; i++) {
                int p = row[i];
                y[j * w + i] = 0.299 * ((p >> 16) & 0xFF) + 0.587 * ((p >> 8) & 0xFF) + 0.114 * (p & 0xFF);
            }
        }
        return y;
    }

    private static void requireSameSize(BufferedImage a, BufferedImage b) {
        if (a.getWidth() != b.getWidth() || a.getHeight() != b.getHeight()) {
            throw new IllegalArgumentException("images must have the same size");
        }
    }
}
