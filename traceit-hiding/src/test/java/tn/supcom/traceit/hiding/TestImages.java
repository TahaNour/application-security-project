package tn.supcom.traceit.hiding;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.SplittableRandom;

/** Deterministic test images and attacks, generated in memory (no binary file in Git). */
public final class TestImages {

    private TestImages() { }

    /** A textured, photo-like RGB image: multi-octave value noise plus soft shapes. */
    public static BufferedImage natural(long seed, int w, int h) {
        SplittableRandom rnd = new SplittableRandom(seed);
        float[][] planes = new float[3][];
        for (int c = 0; c < 3; c++) {
            planes[c] = valueNoise(rnd, w, h);
        }
        double[] base = {60 + rnd.nextInt(130), 60 + rnd.nextInt(130), 60 + rnd.nextInt(130)};
        double contrast = 70 + rnd.nextInt(50);
        int[] argb = new int[w * h];
        for (int i = 0; i < w * h; i++) {
            int r = clamp(base[0] + contrast * planes[0][i]);
            int g = clamp(base[1] + contrast * (0.6 * planes[0][i] + 0.4 * planes[1][i]));
            int b = clamp(base[2] + contrast * planes[2][i]);
            argb[i] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        img.setRGB(0, 0, w, h, argb, 0, w);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        for (int k = 0; k < 6; k++) {
            g.setColor(new java.awt.Color(rnd.nextInt(256), rnd.nextInt(256), rnd.nextInt(256), 90));
            int ew = 20 + rnd.nextInt(w / 3);
            int eh = 20 + rnd.nextInt(h / 3);
            g.fillOval(rnd.nextInt(w), rnd.nextInt(h), ew, eh);
        }
        g.dispose();
        return img;
    }

    private static float[] valueNoise(SplittableRandom rnd, int w, int h) {
        float[] out = new float[w * h];
        double amplitude = 1;
        for (int cell = 96; cell >= 3; cell /= 2) {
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
                    double top = grid[gy * gw + gx] * (1 - tx) + grid[gy * gw + gx + 1] * tx;
                    double bottom = grid[(gy + 1) * gw + gx] * (1 - tx) + grid[(gy + 1) * gw + gx + 1] * tx;
                    out[y * w + x] += (float) (amplitude * (top * (1 - ty) + bottom * ty));
                }
            }
            amplitude *= 0.55;
        }
        return out;
    }

    private static double smooth(double t) {
        return t * t * (3 - 2 * t);
    }

    private static int clamp(double v) {
        return (int) Math.max(0, Math.min(255, Math.round(v)));
    }

    public static byte[] png(BufferedImage img) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ImageIO.write(img, "png", out);
            return out.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] jpeg(BufferedImage img, float quality) {
        ImageWriter writer = ImageIO.getImageWritersByFormatName("jpeg").next();
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (MemoryCacheImageOutputStream out = new MemoryCacheImageOutputStream(bytes)) {
            writer.setOutput(out);
            ImageWriteParam param = writer.getDefaultWriteParam();
            param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            param.setCompressionQuality(quality);
            writer.write(null, new IIOImage(img, null, null), param);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            writer.dispose();
        }
        return bytes.toByteArray();
    }

    public static BufferedImage read(byte[] data) {
        try {
            return ImageIO.read(new ByteArrayInputStream(data));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // ------------------------------------------------------------------- attacks

    public static BufferedImage jpegAttack(BufferedImage img, int quality) {
        return read(jpeg(img, quality / 100f));
    }

    /** Bilinear resize by a factor (Graphics2D, as in the roadmap). */
    public static BufferedImage resize(BufferedImage img, double factor) {
        int w = (int) Math.round(img.getWidth() * factor);
        int h = (int) Math.round(img.getHeight() * factor);
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = out.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.drawImage(img, 0, 0, w, h, null);
        g.dispose();
        return out;
    }

    /** Removes {@code fraction} of the width and of the height, starting at (x, y) fractions. */
    public static BufferedImage crop(BufferedImage img, double fraction, double fx, double fy) {
        int w = (int) Math.round(img.getWidth() * (1 - fraction));
        int h = (int) Math.round(img.getHeight() * (1 - fraction));
        int x = (int) Math.round((img.getWidth() - w) * fx);
        int y = (int) Math.round((img.getHeight() - h) * fy);
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        out.setRGB(0, 0, w, h, img.getRGB(x, y, w, h, null, 0, w), 0, w);
        return out;
    }

    public static BufferedImage gaussianNoise(BufferedImage img, double sigma, long seed) {
        SplittableRandom rnd = new SplittableRandom(seed);
        int w = img.getWidth();
        int h = img.getHeight();
        int[] p = img.getRGB(0, 0, w, h, null, 0, w);
        for (int i = 0; i < p.length; i++) {
            int r = clamp(((p[i] >> 16) & 0xFF) + sigma * gaussian(rnd));
            int g = clamp(((p[i] >> 8) & 0xFF) + sigma * gaussian(rnd));
            int b = clamp((p[i] & 0xFF) + sigma * gaussian(rnd));
            p[i] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        out.setRGB(0, 0, w, h, p, 0, w);
        return out;
    }

    public static BufferedImage median3(BufferedImage img) {
        int w = img.getWidth();
        int h = img.getHeight();
        int[] p = img.getRGB(0, 0, w, h, null, 0, w);
        int[] q = new int[p.length];
        int[] window = new int[9];
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                int value = 0xFF000000;
                for (int shift = 0; shift <= 16; shift += 8) {
                    int n = 0;
                    for (int dy = -1; dy <= 1; dy++) {
                        for (int dx = -1; dx <= 1; dx++) {
                            int xx = Math.min(w - 1, Math.max(0, x + dx));
                            int yy = Math.min(h - 1, Math.max(0, y + dy));
                            window[n++] = (p[yy * w + xx] >> shift) & 0xFF;
                        }
                    }
                    Arrays.sort(window);
                    value |= window[4] << shift;
                }
                q[y * w + x] = value;
            }
        }
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        out.setRGB(0, 0, w, h, q, 0, w);
        return out;
    }

    private static double gaussian(SplittableRandom rnd) {
        double u = 1 - rnd.nextDouble();
        double v = rnd.nextDouble();
        return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
    }

    public static byte[] key(int i) {
        byte[] k = new byte[32];
        new SplittableRandom(0xC0FFEE + i).nextBytes(k);
        return k;
    }
}
