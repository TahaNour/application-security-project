package tn.supcom.traceit.bench;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.util.SplittableRandom;

/**
 * Reproducible photo-like test images (C-S3.1): nothing heavy is committed, the same
 * seed always gives the same image. Each image mixes multi-octave value noise
 * (texture), smooth gradients (sky-like areas, the hardest case for invisibility),
 * soft shapes and a few hard edges (lines, rectangles).
 */
public final class SyntheticImages {

    /** Sizes used in turn: square, landscape, portrait and wide. */
    static final int[][] SIZES = {{512, 512}, {640, 480}, {480, 640}, {768, 512}};

    private SyntheticImages() { }

    public static BufferedImage generate(long seed) {
        int[] size = SIZES[(int) Math.floorMod(seed, SIZES.length)];
        return generate(seed, size[0], size[1]);
    }

    public static BufferedImage generate(long seed, int w, int h) {
        SplittableRandom rnd = new SplittableRandom(seed * 0x9E3779B97F4A7C15L + 1);
        float[] n1 = valueNoise(rnd, w, h, 128);
        float[] n2 = valueNoise(rnd, w, h, 64);
        float[] n3 = valueNoise(rnd, w, h, 96);
        double[] top = randomColor(rnd);
        double[] bottom = randomColor(rnd);
        double texture = 25 + rnd.nextInt(60);
        int[] argb = new int[w * h];
        for (int y = 0; y < h; y++) {
            double t = (double) y / (h - 1);
            for (int x = 0; x < w; x++) {
                int i = y * w + x;
                double r = top[0] * (1 - t) + bottom[0] * t + texture * n1[i];
                double g = top[1] * (1 - t) + bottom[1] * t + texture * (0.5 * n1[i] + 0.5 * n2[i]);
                double b = top[2] * (1 - t) + bottom[2] * t + texture * n3[i];
                argb[i] = 0xFF000000 | (clamp(r) << 16) | (clamp(g) << 8) | clamp(b);
            }
        }
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        img.setRGB(0, 0, w, h, argb, 0, w);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        for (int k = 0; k < 8; k++) {
            g.setColor(new Color(rnd.nextInt(256), rnd.nextInt(256), rnd.nextInt(256), 60 + rnd.nextInt(120)));
            int ew = 16 + rnd.nextInt(w / 3);
            int eh = 16 + rnd.nextInt(h / 3);
            if (rnd.nextBoolean()) {
                g.fillOval(rnd.nextInt(w), rnd.nextInt(h), ew, eh);
            } else {
                g.fillRect(rnd.nextInt(w), rnd.nextInt(h), ew, eh);
            }
        }
        g.setStroke(new BasicStroke(1 + rnd.nextInt(4)));
        for (int k = 0; k < 6; k++) {
            g.setColor(new Color(rnd.nextInt(256), rnd.nextInt(256), rnd.nextInt(256)));
            g.drawLine(rnd.nextInt(w), rnd.nextInt(h), rnd.nextInt(w), rnd.nextInt(h));
        }
        g.dispose();
        return img;
    }

    private static double[] randomColor(SplittableRandom rnd) {
        return new double[] {40 + rnd.nextInt(170), 40 + rnd.nextInt(170), 40 + rnd.nextInt(170)};
    }

    private static float[] valueNoise(SplittableRandom rnd, int w, int h, int largestCell) {
        float[] out = new float[w * h];
        double amplitude = 1;
        for (int cell = largestCell; cell >= 2; cell /= 2) {
            int gw = w / cell + 2;
            int gh = h / cell + 2;
            double[] grid = new double[gw * gh];
            for (int i = 0; i < grid.length; i++) {
                grid[i] = rnd.nextDouble() * 2 - 1;
            }
            for (int y = 0; y < h; y++) {
                double fy = (double) y / cell;
                int gy = (int) fy;
                double ty = smooth(fy - gy);
                for (int x = 0; x < w; x++) {
                    double fx = (double) x / cell;
                    int gx = (int) fx;
                    double tx = smooth(fx - gx);
                    double a = grid[gy * gw + gx] * (1 - tx) + grid[gy * gw + gx + 1] * tx;
                    double b = grid[(gy + 1) * gw + gx] * (1 - tx) + grid[(gy + 1) * gw + gx + 1] * tx;
                    out[y * w + x] += (float) (amplitude * (a * (1 - ty) + b * ty));
                }
            }
            amplitude *= 0.6;
        }
        return out;
    }

    private static double smooth(double t) {
        return t * t * (3 - 2 * t);
    }

    private static int clamp(double v) {
        return (int) Math.max(0, Math.min(255, Math.round(v)));
    }
}
