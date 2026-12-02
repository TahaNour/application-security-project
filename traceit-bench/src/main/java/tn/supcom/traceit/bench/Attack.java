package tn.supcom.traceit.bench;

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
import java.util.function.BiFunction;

/**
 * Reference attacks of the roadmap (C-S2.1 / C-S3.1), each with its target recovery rate.
 * JPEG through {@link ImageWriteParam}, resizing through {@link Graphics2D} with bilinear
 * interpolation, cropping, Gaussian noise and a 3x3 median filter.
 */
public enum Attack {

    NONE("none", 1.00, (img, seed) -> img),
    JPEG_75("jpeg-q75", 0.95, (img, seed) -> jpeg(img, 0.75f)),
    JPEG_70("jpeg-q70", 0.95, (img, seed) -> jpeg(img, 0.70f)),
    RESIZE_50("resize-50%", 0.95, (img, seed) -> resize(img, 0.50)),
    RESIZE_75("resize-75%", 0.95, (img, seed) -> resize(img, 0.75)),
    RESIZE_200("resize-200%", 0.95, (img, seed) -> resize(img, 2.00)),
    CROP_20("crop-20%", 0.95, Attack::crop),
    NOISE_2("noise-sigma2", 0.95, (img, seed) -> noise(img, 2.0, seed)),
    MEDIAN_3("median-3x3", 0.90, (img, seed) -> median(img));

    private final String label;
    private final double target;
    private final BiFunction<BufferedImage, Long, BufferedImage> operation;

    Attack(String label, double target, BiFunction<BufferedImage, Long, BufferedImage> operation) {
        this.label = label;
        this.target = target;
        this.operation = operation;
    }

    public String label() {
        return label;
    }

    /** Minimum recovery rate required by the roadmap. */
    public double target() {
        return target;
    }

    public BufferedImage apply(BufferedImage img, long seed) {
        return operation.apply(img, seed);
    }

    static BufferedImage jpeg(BufferedImage img, float quality) {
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
        try {
            return ImageIO.read(new ByteArrayInputStream(bytes.toByteArray()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static BufferedImage resize(BufferedImage img, double factor) {
        int w = (int) Math.round(img.getWidth() * factor);
        int h = (int) Math.round(img.getHeight() * factor);
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = out.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.drawImage(img, 0, 0, w, h, null);
        g.dispose();
        return out;
    }

    /** Removes 20 % of the width and of the height, at a position that depends on the seed. */
    static BufferedImage crop(BufferedImage img, long seed) {
        SplittableRandom rnd = new SplittableRandom(seed);
        int w = (int) Math.round(img.getWidth() * 0.8);
        int h = (int) Math.round(img.getHeight() * 0.8);
        int x = rnd.nextInt(img.getWidth() - w + 1);
        int y = rnd.nextInt(img.getHeight() - h + 1);
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        out.setRGB(0, 0, w, h, img.getRGB(x, y, w, h, null, 0, w), 0, w);
        return out;
    }

    static BufferedImage noise(BufferedImage img, double sigma, long seed) {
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

    static BufferedImage median(BufferedImage img) {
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

    private static int clamp(double v) {
        return (int) Math.max(0, Math.min(255, Math.round(v)));
    }
}
