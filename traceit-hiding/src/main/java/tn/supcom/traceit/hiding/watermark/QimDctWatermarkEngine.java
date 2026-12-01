package tn.supcom.traceit.hiding.watermark;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.traceit.hiding.WatermarkEngine;
import tn.supcom.traceit.hiding.util.KeyStream;

import java.awt.image.BufferedImage;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/**
 * Robust, blind, keyed watermark W-03 (C-S2.1, SEC-MARK-01): DCT 8x8 on the luminance,
 * QIM with DELTA = 24 on coefficient (2,3), 64 bits coded BCH(127,64), blocks permuted
 * by K_wm. Coefficient (3,2) is left free for the Tardos fingerprint (SEC-FING-02).
 *
 * <h2>Message</h2>
 * 64 bits = 48-bit work id + CRC-16 ({@link WatermarkPayload}), encoded with BCH(127,64)
 * (t = 10). Each of the 127 code bits is repeated over many blocks and decided by a
 * weighted vote (sum of soft decisions). If BCH fails or the CRC is wrong,
 * {@link #extract} returns {@code Optional.empty()} ("undetermined"), never a guess.
 *
 * <h2>One bit in one block</h2>
 * Y = 0.299 R + 0.587 G + 0.114 B (BT.601). Coefficient c = DCT(2,3) of the block is
 * quantised with QIM: bit 0 on the lattice 24k, bit 1 on 24k + 12. Extraction picks the
 * nearest lattice without the original (blind). The change of Y is added equally to
 * R, G and B (chrominance unchanged), then rounded and clamped. DELTA = 24 is the
 * robustness/invisibility trade-off: the largest change of c is 12, so of a pixel
 * 12 x 0.25 = 3 grey levels; it is also twice the JPEG quality-75 step of (2,3)
 * (24 x 50 % = 12), so on an aligned grid JPEG 75 maps lattice points onto themselves.
 *
 * <h2>Keyed layout and blind synchronisation</h2>
 * Blocks are grouped in 12x12-block tiles. Inside a tile the block-to-bit assignment is
 * a Fisher-Yates permutation and each block gets a keyed bit flip, both drawn from
 * HMAC-SHA256 streams of K_wm. The extractor searches the 8x8 grid offset (64
 * candidates: (0, 0) first, then those where the coefficients sit closest to the lattice)
 * and the tile offset (144 candidates, each checked by BCH + CRC): a CROP is handled
 * blindly.
 * A RESIZE is handled by flux D: the original is found by pHash and the suspect image is
 * brought back to its geometry by {@link Registration} before extraction.
 *
 * <h2>Fail-closed embedding</h2>
 * The result is extracted again; if the payload cannot be read back,
 * {@link WatermarkException} is thrown and no certificate must be issued.
 *
 * Out of scope (cahier des charges): rotations above 1 degree, warping, print and scan.
 */
@ApplicationScoped
public class QimDctWatermarkEngine implements WatermarkEngine {

    static final double DELTA = 24.0;
    static final int TILE = 12;
    /** The search looks at a centred window of at most this many pixels per side. */
    static final int SEARCH_WINDOW = 1024;
    /**
     * Grid offsets whose 144 tile offsets are tried: (0, 0) first (the image was not
     * cropped), then the best-ranked others. JPEG's own 8x8 quantisation can make a wrong
     * offset rank above the right one (measured at quality 80 to 90), so the ranking alone
     * is not trusted.
     */
    static final int CANDIDATE_OFFSETS = 5;
    static final int PASSES = 2;
    public static final int MIN_SIDE = 128;
    /** Coefficient (u = vertical, v = horizontal frequency) carrying the watermark. */
    static final int U = 2;
    static final int V = 3;

    @Override
    public BufferedImage embed(BufferedImage img, byte[] payload8Bytes, byte[] key) {
        Objects.requireNonNull(img, "img");
        requireKey(key);
        if (!WatermarkPayload.isValid(payload8Bytes)) {
            throw new IllegalArgumentException("payload must be built with WatermarkPayload.of");
        }
        int w = img.getWidth();
        int h = img.getHeight();
        if (w < MIN_SIDE || h < MIN_SIDE) {
            throw new IllegalArgumentException("image too small to be watermarked");
        }
        boolean[] codeword = Bch127.encode(WatermarkPayload.toLong(payload8Bytes));
        Layout layout = new Layout(key);

        int[] argb = img.getRGB(0, 0, w, h, null, 0, w);
        // Pass 2 re-measures the rounded, clamped image and corrects what was lost.
        for (int pass = 0; pass < PASSES; pass++) {
            float[] before = luma(argb);
            float[] y = before.clone();
            for (int by = 0; by < h / 8; by++) {
                for (int bx = 0; bx < w / 8; bx++) {
                    int cell = layout.cell(bx, by);
                    boolean bit = codeword[layout.cellBit[cell]] ^ layout.cellFlip[cell];
                    double c = coefficient(y, w, bx * 8, by * 8);
                    addBasis(y, w, bx * 8, by * 8, qim(c, bit) - c);
                }
            }
            for (int i = 0; i < argb.length; i++) {
                float d = y[i] - before[i];
                if (d != 0) {
                    argb[i] = KochZhaoWatermark.addLuma(argb[i], d);
                }
            }
        }
        boolean alpha = img.getColorModel().hasAlpha();
        BufferedImage out = new BufferedImage(w, h, alpha ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        out.setRGB(0, 0, w, h, argb, 0, w);

        Optional<byte[]> check = extract(out, key);
        if (check.isEmpty() || !Arrays.equals(check.get(), payload8Bytes)) {
            throw new WatermarkException("watermark not readable after embedding");
        }
        return out;
    }

    @Override
    public Optional<byte[]> extract(BufferedImage img, byte[] key) {
        requireKey(key);
        if (img == null || img.getWidth() < 64 || img.getHeight() < 64) {
            return Optional.empty();
        }
        int w = img.getWidth();
        int h = img.getHeight();
        return extract(luma(img.getRGB(0, 0, w, h, null, 0, w)), w, h, new Layout(key));
    }

    /**
     * Informed reading (flux D, step 4), when the stored visual found by pHash is known and
     * the suspect has been brought back to its geometry by {@link Registration}.
     *
     * Low-pass transformations (resizing, median filter, strong JPEG) shrink coefficient
     * (2,3) by a gain g < 1, which moves it off the QIM lattice. The reference gives
     * g = sum(c_suspect c_reference) / sum(c_reference^2), estimated per tile of 12x12
     * blocks (the attenuation depends on the content); the suspect coefficients are
     * divided by g, then decoded as usual. The bits still come from the suspect only: the
     * reference never supplies the payload.
     *
     * @param reference the stored (marked) visual, same size as {@code suspect}
     */
    public Optional<byte[]> extractInformed(BufferedImage suspect, BufferedImage reference, byte[] key) {
        requireKey(key);
        int w = suspect.getWidth();
        int h = suspect.getHeight();
        if (reference.getWidth() != w || reference.getHeight() != h || w < 64 || h < 64) {
            return Optional.empty();
        }
        float[] ys = luma(suspect.getRGB(0, 0, w, h, null, 0, w));
        float[] yr = luma(reference.getRGB(0, 0, w, h, null, 0, w));
        int nbx = w / 8;
        int nby = h / 8;
        double[] cs = new double[nbx * nby];
        double[] cr = new double[nbx * nby];
        for (int by = 0; by < nby; by++) {
            for (int bx = 0; bx < nbx; bx++) {
                cs[by * nbx + bx] = coefficient(ys, w, bx * 8, by * 8);
                cr[by * nbx + bx] = coefficient(yr, w, bx * 8, by * 8);
            }
        }
        Layout layout = new Layout(key);
        double[] sums = new double[Bch127.N];
        for (int ty = 0; ty < nby; ty += TILE) {
            for (int tx = 0; tx < nbx; tx += TILE) {
                double num = 0;
                double den = 0;
                for (int by = ty; by < Math.min(nby, ty + TILE); by++) {
                    for (int bx = tx; bx < Math.min(nbx, tx + TILE); bx++) {
                        num += cs[by * nbx + bx] * cr[by * nbx + bx];
                        den += cr[by * nbx + bx] * cr[by * nbx + bx];
                    }
                }
                double gain = den == 0 ? 1 : num / den;
                if (gain < 0.2 || gain > 5) {
                    continue; // this tile does not look like the reference: no vote
                }
                for (int by = ty; by < Math.min(nby, ty + TILE); by++) {
                    for (int bx = tx; bx < Math.min(nbx, tx + TILE); bx++) {
                        int cell = layout.cell(bx, by);
                        double s = soft(cs[by * nbx + bx] / gain);
                        sums[layout.cellBit[cell]] += layout.cellFlip[cell] ? -s : s;
                    }
                }
            }
        }
        return decode(sums);
    }

    /** Blind search over grid offsets and tile offsets. */
    private static Optional<byte[]> extract(float[] y, int w, int h, Layout layout) {
        int ww = Math.min(w, SEARCH_WINDOW);
        int wh = Math.min(h, SEARCH_WINDOW);
        int x0 = (w - ww) / 2;
        int y0 = (h - wh) / 2;
        int hw = ww - 7;

        // Horizontal 8-tap pass once for every position; a block coefficient is then the
        // 8-tap vertical combination of this plane (the (2,3) basis is separable).
        double[] colWeights = Dct8.C[V];
        double[] rowWeights = Dct8.C[U];
        float[] horizontal = new float[wh * hw];
        for (int yy = 0; yy < wh; yy++) {
            int src = (y0 + yy) * w + x0;
            for (int xx = 0; xx < hw; xx++) {
                double s = 0;
                for (int c = 0; c < 8; c++) {
                    s += colWeights[c] * y[src + xx + c];
                }
                horizontal[yy * hw + xx] = (float) s;
            }
        }

        // Rank the 64 grid offsets: on the right grid, coefficients sit on multiples of
        // DELTA / 2, so cos(2 pi c / (DELTA / 2)) averages close to 1 (0 elsewhere).
        double[] concentration = new double[64];
        for (int dy = 0; dy < 8; dy++) {
            for (int dx = 0; dx < 8; dx++) {
                int nbx = (ww - dx) / 8;
                int nby = (wh - dy) / 8;
                double sum = 0;
                for (int j = 0; j < nby; j++) {
                    for (int i = 0; i < nbx; i++) {
                        double c = verticalTap(horizontal, hw, dx + 8 * i, dy + 8 * j, rowWeights);
                        sum += Math.cos(2 * Math.PI * c / (DELTA / 2));
                    }
                }
                concentration[dy * 8 + dx] = nbx * nby == 0 ? -1 : sum / (nbx * nby);
            }
        }
        Integer[] order = new Integer[64];
        for (int k = 0; k < 64; k++) {
            order[k] = k;
        }
        concentration[0] = Double.POSITIVE_INFINITY; // offset (0, 0) is always tried first
        Arrays.sort(order, (a, b) -> Double.compare(concentration[b], concentration[a]));

        for (int candidate = 0; candidate < CANDIDATE_OFFSETS; candidate++) {
            int dx = order[candidate] % 8;
            int dy = order[candidate] / 8;
            int nbx = (ww - dx) / 8;
            int nby = (wh - dy) / 8;
            // Soft decisions summed per observed tile position; a tile offset only
            // relabels these groups, so the 144 hypotheses cost 144 x 144 additions.
            double[] group = new double[TILE * TILE];
            for (int j = 0; j < nby; j++) {
                for (int i = 0; i < nbx; i++) {
                    double c = verticalTap(horizontal, hw, dx + 8 * i, dy + 8 * j, rowWeights);
                    group[(j % TILE) * TILE + (i % TILE)] += soft(c);
                }
            }
            for (int ty = 0; ty < TILE; ty++) {
                for (int tx = 0; tx < TILE; tx++) {
                    double[] sums = new double[Bch127.N];
                    for (int pj = 0; pj < TILE; pj++) {
                        for (int pi = 0; pi < TILE; pi++) {
                            int cell = ((pj + ty) % TILE) * TILE + (pi + tx) % TILE;
                            double v = group[pj * TILE + pi];
                            sums[layout.cellBit[cell]] += layout.cellFlip[cell] ? -v : v;
                        }
                    }
                    Optional<byte[]> decoded = decode(sums);
                    if (decoded.isPresent()) {
                        return decoded;
                    }
                }
            }
        }
        return Optional.empty();
    }

    private static double verticalTap(float[] horizontal, int stride, int x, int y, double[] rowWeights) {
        double s = 0;
        for (int r = 0; r < 8; r++) {
            s += rowWeights[r] * horizontal[(y + r) * stride + x];
        }
        return s;
    }

    /** DCT coefficient (2,3) of the 8x8 block at (x0, y0). */
    static double coefficient(float[] plane, int stride, int x0, int y0) {
        double s = 0;
        for (int r = 0; r < 8; r++) {
            double row = 0;
            int base = (y0 + r) * stride + x0;
            for (int c = 0; c < 8; c++) {
                row += Dct8.C[V][c] * plane[base + c];
            }
            s += Dct8.C[U][r] * row;
        }
        return s;
    }

    /** Changes coefficient (2,3) of the block by {@code amount} (orthonormal basis). */
    static void addBasis(float[] plane, int stride, int x0, int y0, double amount) {
        for (int r = 0; r < 8; r++) {
            int base = (y0 + r) * stride + x0;
            double rowAmount = amount * Dct8.C[U][r];
            for (int c = 0; c < 8; c++) {
                plane[base + c] += (float) (rowAmount * Dct8.C[V][c]);
            }
        }
    }

    /** QIM: nearest point of the lattice DELTA*k (bit 0) or DELTA*k + DELTA/2 (bit 1). */
    static double qim(double c, boolean bit) {
        double offset = bit ? DELTA / 2 : 0;
        return DELTA * Math.round((c - offset) / DELTA) + offset;
    }

    /** Soft decision in [-1, 1]: -1 on the bit-0 lattice, +1 on the bit-1 lattice. */
    static double soft(double c) {
        double r = c - DELTA * Math.floor(c / DELTA);
        double distanceToZero = Math.min(r, DELTA - r);
        return 4 * distanceToZero / DELTA - 1;
    }

    private static Optional<byte[]> decode(double[] sums) {
        boolean[] bits = new boolean[Bch127.N];
        for (int i = 0; i < Bch127.N; i++) {
            bits[i] = sums[i] > 0;
        }
        OptionalLong message = Bch127.decode(bits);
        if (message.isEmpty()) {
            return Optional.empty();
        }
        byte[] payload = WatermarkPayload.fromLong(message.getAsLong());
        return WatermarkPayload.isValid(payload) ? Optional.of(payload) : Optional.empty();
    }

    static float[] luma(int[] argb) {
        float[] y = new float[argb.length];
        for (int i = 0; i < argb.length; i++) {
            int p = argb[i];
            y[i] = (float) (0.299 * ((p >> 16) & 0xFF) + 0.587 * ((p >> 8) & 0xFF) + 0.114 * (p & 0xFF));
        }
        return y;
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length < 16) {
            throw new IllegalArgumentException("watermark key must have at least 128 bits");
        }
    }

    /** Keyed block layout: which code bit each tile cell carries, and its bit flip. */
    static final class Layout {
        final int[] cellBit = new int[TILE * TILE];
        final boolean[] cellFlip = new boolean[TILE * TILE];

        Layout(byte[] key) {
            KeyStream stream = new KeyStream(key, "traceit/watermark/v2/blocks");
            int[] permutation = stream.permutation(TILE * TILE); // Fisher-Yates
            for (int i = 0; i < permutation.length; i++) {
                cellBit[permutation[i]] = i % Bch127.N;
            }
            for (int c = 0; c < cellFlip.length; c++) {
                cellFlip[c] = stream.nextBoolean();
            }
        }

        int cell(int bx, int by) {
            return (by % TILE) * TILE + (bx % TILE);
        }
    }
}
