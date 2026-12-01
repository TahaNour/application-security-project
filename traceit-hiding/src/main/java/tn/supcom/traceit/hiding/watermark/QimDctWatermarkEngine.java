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
 * Robust, blind, keyed watermark: DCT 8x8 + QIM + BCH(127,64) (C-S2.1, SEC-MARK-01).
 *
 * <h2>Message</h2>
 * 64 bits = 48-bit work id + CRC-16 ({@link WatermarkPayload}), encoded with BCH(127,64)
 * (t = 10). Each of the 127 code bits is repeated over many blocks and decided by a
 * weighted vote (sum of soft decisions). If BCH fails or the CRC is wrong,
 * {@link #extract} returns {@code Optional.empty()} ("undetermined"), never a guess.
 *
 * <h2>Embedding one bit in one block</h2>
 * Luminance Y = 0.299 R + 0.587 G + 0.114 B (BT.601). One DCT coefficient c of the block
 * is quantised with QIM, step DELTA: bit 0 on the lattice DELTA k, bit 1 on DELTA k + DELTA/2.
 * Extraction picks the nearest lattice, without the original image. The change of Y is
 * added equally to R, G and B (chrominance unchanged), then rounded and clamped.
 * DELTA = 24 (native layer) is the robustness / invisibility trade-off: the largest
 * change of c is 12, the largest pixel change 12 x 0.25 = 3 grey levels. The canonical
 * layer uses DELTA = 12. With both layers: about 47 dB PSNR and 0.98+ SSIM.
 * It is also twice the JPEG quality-75 step of coefficient (2,3) (24 x 50 % = 12), so on
 * an aligned grid JPEG 75 maps lattice points onto themselves.
 *
 * <h2>Two layers carrying the same codeword</h2>
 * <ul>
 *   <li><b>Native layer</b>: coefficient (2,3) of the 8x8 blocks of the image itself,
 *       blocks grouped in 12x12-block tiles. Robust to JPEG, noise, filtering and
 *       CROPPING: the extractor searches the pixel offset (64 candidates, ranked by how
 *       close the coefficients are to the lattice) and the tile offset (144 candidates,
 *       checked by BCH + CRC).</li>
 *   <li><b>Canonical layer</b>: coefficient (3,2) of the 8x8 blocks of the image
 *       resampled so that its short side is 256 px, in 16x16-block tiles. Robust to
 *       RESIZING (any uniform scale): the extractor resamples the suspect image to the
 *       same canonical grid, whatever its current size.</li>
 * </ul>
 * Inside a tile, the block-to-bit assignment is a Fisher-Yates permutation and each
 * block gets a keyed bit flip; both come from HMAC-SHA256 streams of the organisation
 * key K_wm ({@code KeyService.derive("watermark", orgId)}). Without the key the bits can
 * neither be read nor targeted.
 *
 * <h2>Fail-closed embedding</h2>
 * After embedding, the result is extracted again; if the payload cannot be read back
 * (flat or saturated image), {@link WatermarkException} is thrown and no certificate
 * must be issued.
 *
 * Out of scope: rotations above about 1 degree, aspect-ratio changes, print and scan.
 */
@ApplicationScoped
public class QimDctWatermarkEngine implements WatermarkEngine {

    static final double DELTA = 24.0;
    static final int CANONICAL_SHORT_SIDE = 256;
    static final int MAX_ASPECT = 16;
    static final int NATIVE_TILE = 12;
    static final int CANONICAL_TILE = 16;
    /** The native search looks at a centred window of at most this many pixels per side. */
    static final int SEARCH_WINDOW = 1024;
    /** Pixel offsets (out of 64) whose 144 tile offsets are tried. */
    static final int CANDIDATE_OFFSETS = 3;
    static final int CANONICAL_ITERATIONS = 3;
    /**
     * QIM step of the canonical layer. That layer is read on a down-sampled (averaged)
     * grid where JPEG and noise are already attenuated, so half the native step keeps
     * every attack of the bench above target while keeping SSIM above 0.98.
     */
    static final double CANONICAL_DELTA = 12.0;
    static final int PASSES = 2;
    public static final int MIN_SIDE = 128;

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
        Layer canonical = Layer.canonical(key);
        Layer nativeLayer = Layer.nativeLayer(key);

        int[] argb = img.getRGB(0, 0, w, h, null, 0, w);
        // Pass 2 re-measures the rounded, clamped image and corrects what was lost.
        for (int pass = 0; pass < PASSES; pass++) {
            float[] before = luma(argb);
            float[] y = before.clone();
            embedCanonical(y, w, h, codeword, canonical);
            embedNative(y, w, h, codeword, nativeLayer);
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
        float[] y = luma(img.getRGB(0, 0, w, h, null, 0, w));
        Optional<byte[]> result = extractCanonical(y, w, h, Layer.canonical(key));
        return result.isPresent() ? result : extractNative(y, w, h, Layer.nativeLayer(key));
    }

    // ---------------------------------------------------------------- native layer

    private static void embedNative(float[] y, int w, int h, boolean[] codeword, Layer layer) {
        for (int by = 0; by < h / 8; by++) {
            for (int bx = 0; bx < w / 8; bx++) {
                int cell = layer.cell(bx, by);
                boolean bit = codeword[layer.cellBit[cell]] ^ layer.cellFlip[cell];
                double c = layer.coefficient(y, w, bx * 8, by * 8);
                layer.addBasis(y, w, bx * 8, by * 8, qim(c, bit, layer.delta) - c);
            }
        }
    }

    /** Blind search over pixel offsets and tile offsets (robust to cropping). */
    Optional<byte[]> extractNative(float[] y, int w, int h, Layer layer) {
        int ww = Math.min(w, SEARCH_WINDOW);
        int wh = Math.min(h, SEARCH_WINDOW);
        int x0 = (w - ww) / 2;
        int y0 = (h - wh) / 2;
        int hw = ww - 7;
        int tile = layer.tile;

        // Horizontal 8-tap pass once for every position; a block coefficient is then
        // the 8-tap vertical combination of this plane.
        float[] horizontal = new float[wh * hw];
        for (int yy = 0; yy < wh; yy++) {
            int src = (y0 + yy) * w + x0;
            for (int xx = 0; xx < hw; xx++) {
                double s = 0;
                for (int c = 0; c < 8; c++) {
                    s += layer.colWeights[c] * y[src + xx + c];
                }
                horizontal[yy * hw + xx] = (float) s;
            }
        }

        // Rank the 64 pixel offsets: on the right grid, coefficients sit on multiples of
        // DELTA / 2, so cos(2 pi c / (DELTA / 2)) averages close to 1.
        double[] concentration = new double[64];
        for (int dy = 0; dy < 8; dy++) {
            for (int dx = 0; dx < 8; dx++) {
                int nbx = (ww - dx) / 8;
                int nby = (wh - dy) / 8;
                double sum = 0;
                for (int j = 0; j < nby; j++) {
                    for (int i = 0; i < nbx; i++) {
                        double c = verticalTap(horizontal, hw, dx + 8 * i, dy + 8 * j, layer.rowWeights);
                        sum += Math.cos(2 * Math.PI * c / (layer.delta / 2));
                    }
                }
                concentration[dy * 8 + dx] = nbx * nby == 0 ? -1 : sum / (nbx * nby);
            }
        }
        Integer[] order = new Integer[64];
        for (int k = 0; k < 64; k++) {
            order[k] = k;
        }
        Arrays.sort(order, (a, b) -> Double.compare(concentration[b], concentration[a]));

        for (int candidate = 0; candidate < CANDIDATE_OFFSETS; candidate++) {
            int dx = order[candidate] % 8;
            int dy = order[candidate] / 8;
            int nbx = (ww - dx) / 8;
            int nby = (wh - dy) / 8;
            // Soft decisions summed per observed tile position; a tile offset only
            // relabels these groups, so the 144 hypotheses cost 144 x 144 additions.
            double[] group = new double[tile * tile];
            for (int j = 0; j < nby; j++) {
                for (int i = 0; i < nbx; i++) {
                    double c = verticalTap(horizontal, hw, dx + 8 * i, dy + 8 * j, layer.rowWeights);
                    group[(j % tile) * tile + (i % tile)] += soft(c, layer.delta);
                }
            }
            for (int ty = 0; ty < tile; ty++) {
                for (int tx = 0; tx < tile; tx++) {
                    double[] sums = new double[Bch127.N];
                    for (int pj = 0; pj < tile; pj++) {
                        for (int pi = 0; pi < tile; pi++) {
                            int cell = ((pj + ty) % tile) * tile + (pi + tx) % tile;
                            double v = group[pj * tile + pi];
                            sums[layer.cellBit[cell]] += layer.cellFlip[cell] ? -v : v;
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

    // ------------------------------------------------------------- canonical layer

    private static void embedCanonical(float[] y, int w, int h, boolean[] codeword, Layer layer) {
        int[] size = canonicalSize(w, h);
        int cw = size[0];
        int ch = size[1];
        Resampler resampler = new Resampler(w, h, cw, ch);
        int nbx = cw / 8;
        int nby = ch / 8;
        float[] yc = resampler.apply(y);
        double[] target = new double[nbx * nby];
        for (int by = 0; by < nby; by++) {
            for (int bx = 0; bx < nbx; bx++) {
                int cell = layer.cell(bx, by);
                boolean bit = codeword[layer.cellBit[cell]] ^ layer.cellFlip[cell];
                target[by * nbx + bx] = qim(layer.coefficient(yc, cw, bx * 8, by * 8), bit, layer.delta);
            }
        }
        for (int iteration = 0; iteration < CANONICAL_ITERATIONS; iteration++) {
            if (iteration > 0) {
                yc = resampler.apply(y);
            }
            float[] correction = new float[cw * ch];
            boolean changed = false;
            for (int by = 0; by < nby; by++) {
                for (int bx = 0; bx < nbx; bx++) {
                    double error = target[by * nbx + bx] - layer.coefficient(yc, cw, bx * 8, by * 8);
                    if (Math.abs(error) > 0.05) {
                        layer.addBasis(correction, cw, bx * 8, by * 8, error);
                        changed = true;
                    }
                }
            }
            if (!changed) {
                break;
            }
            resampler.spread(correction, y);
        }
    }

    /** Resamples to the canonical grid and decodes (robust to resizing). */
    Optional<byte[]> extractCanonical(float[] y, int w, int h, Layer layer) {
        int[] size = canonicalSize(w, h);
        int cw = size[0];
        int ch = size[1];
        float[] yc = new Resampler(w, h, cw, ch).apply(y);
        double[] sums = new double[Bch127.N];
        for (int by = 0; by < ch / 8; by++) {
            for (int bx = 0; bx < cw / 8; bx++) {
                int cell = layer.cell(bx, by);
                double s = soft(layer.coefficient(yc, cw, bx * 8, by * 8), layer.delta);
                sums[layer.cellBit[cell]] += layer.cellFlip[cell] ? -s : s;
            }
        }
        return decode(sums);
    }

    /** Canonical size: short side 256 px, aspect ratio kept (bounded to 16:1). */
    static int[] canonicalSize(int w, int h) {
        int shortSide = CANONICAL_SHORT_SIDE;
        int longSide;
        if (w <= h) {
            longSide = (int) Math.min((long) shortSide * MAX_ASPECT, Math.round((double) shortSide * h / w));
            return new int[] {shortSide, longSide};
        }
        longSide = (int) Math.min((long) shortSide * MAX_ASPECT, Math.round((double) shortSide * w / h));
        return new int[] {longSide, shortSide};
    }

    // ---------------------------------------------------------------- shared parts

    /** QIM: nearest point of the lattice DELTA*k (bit 0) or DELTA*k + DELTA/2 (bit 1). */
    static double qim(double c, boolean bit, double delta) {
        double offset = bit ? delta / 2 : 0;
        return delta * Math.round((c - offset) / delta) + offset;
    }

    /** Soft decision in [-1, 1]: -1 on the bit-0 lattice, +1 on the bit-1 lattice. */
    static double soft(double c, double delta) {
        double r = c - delta * Math.floor(c / delta);
        double distanceToZero = Math.min(r, delta - r);
        return 4 * distanceToZero / delta - 1;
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

    /** One watermark layer: tile geometry, keyed cell-to-bit map and the DCT basis used. */
    static final class Layer {
        final int tile;
        final double delta;
        final double[] rowWeights;
        final double[] colWeights;
        final int[] cellBit;
        final boolean[] cellFlip;

        private Layer(byte[] key, String label, int tile, int u, int v, double delta) {
            this.tile = tile;
            this.delta = delta;
            this.rowWeights = Dct8.C[u].clone();
            this.colWeights = Dct8.C[v].clone();
            KeyStream stream = new KeyStream(key, "traceit/watermark/v1/" + label);
            int cells = tile * tile;
            int[] permutation = stream.permutation(cells);
            this.cellBit = new int[cells];
            for (int i = 0; i < cells; i++) {
                cellBit[permutation[i]] = i % Bch127.N;
            }
            this.cellFlip = new boolean[cells];
            for (int c = 0; c < cells; c++) {
                cellFlip[c] = stream.nextBoolean();
            }
        }

        static Layer nativeLayer(byte[] key) {
            return new Layer(key, "native", NATIVE_TILE, 2, 3, DELTA);
        }

        static Layer canonical(byte[] key) {
            return new Layer(key, "canonical", CANONICAL_TILE, 3, 2, CANONICAL_DELTA);
        }

        int cell(int bx, int by) {
            return (by % tile) * tile + (bx % tile);
        }

        double coefficient(float[] plane, int stride, int x0, int y0) {
            double s = 0;
            for (int r = 0; r < 8; r++) {
                double row = 0;
                int base = (y0 + r) * stride + x0;
                for (int c = 0; c < 8; c++) {
                    row += colWeights[c] * plane[base + c];
                }
                s += rowWeights[r] * row;
            }
            return s;
        }

        void addBasis(float[] plane, int stride, int x0, int y0, double amount) {
            for (int r = 0; r < 8; r++) {
                int base = (y0 + r) * stride + x0;
                double rowAmount = amount * rowWeights[r];
                for (int c = 0; c < 8; c++) {
                    plane[base + c] += (float) (rowAmount * colWeights[c]);
                }
            }
        }
    }
}
