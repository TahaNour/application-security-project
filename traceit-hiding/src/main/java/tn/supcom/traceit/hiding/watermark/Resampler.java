package tn.supcom.traceit.hiding.watermark;

/**
 * Separable resampling of one image plane, used by {@link Registration} and
 * {@link PerceptualHash}. Down-sampling uses exact area averaging (each output sample is
 * the mean of the input area it covers, fractional pixels weighted by their overlap);
 * up-sampling uses bilinear interpolation.
 */
final class Resampler {

    /** Per output sample: the input indices it reads and their weights. */
    private record Axis(int[][] index, float[][] weight, int inSize, int outSize) { }

    private final Axis x;
    private final Axis y;

    Resampler(int inWidth, int inHeight, int outWidth, int outHeight) {
        this.x = axis(inWidth, outWidth);
        this.y = axis(inHeight, outHeight);
    }

    int outWidth() {
        return x.outSize;
    }

    int outHeight() {
        return y.outSize;
    }

    /** Resamples {@code in} (inWidth x inHeight) to outWidth x outHeight. */
    float[] apply(float[] in) {
        int inW = x.inSize;
        int outW = x.outSize;
        int inH = y.inSize;
        int outH = y.outSize;
        float[] rows = new float[inH * outW]; // horizontal pass
        for (int r = 0; r < inH; r++) {
            int base = r * inW;
            for (int j = 0; j < outW; j++) {
                int[] idx = x.index[j];
                float[] wt = x.weight[j];
                float s = 0;
                for (int k = 0; k < idx.length; k++) {
                    s += wt[k] * in[base + idx[k]];
                }
                rows[r * outW + j] = s;
            }
        }
        float[] out = new float[outH * outW]; // vertical pass
        for (int i = 0; i < outH; i++) {
            int[] idx = y.index[i];
            float[] wt = y.weight[i];
            for (int k = 0; k < idx.length; k++) {
                float weight = wt[k];
                int src = idx[k] * outW;
                for (int j = 0; j < outW; j++) {
                    out[i * outW + j] += weight * rows[src + j];
                }
            }
        }
        return out;
    }

    private static Axis axis(int in, int out) {
        int[][] index = new int[out][];
        float[][] weight = new float[out][];
        if (out <= in) {
            double scale = (double) in / out;
            for (int j = 0; j < out; j++) {
                double start = j * scale;
                double end = (j + 1) * scale;
                int first = (int) Math.floor(start);
                int last = Math.min(in - 1, (int) Math.ceil(end) - 1);
                int count = last - first + 1;
                index[j] = new int[count];
                weight[j] = new float[count];
                for (int k = 0; k < count; k++) {
                    int i = first + k;
                    double overlap = Math.min(end, i + 1) - Math.max(start, i);
                    index[j][k] = i;
                    weight[j][k] = (float) (Math.max(0, overlap) / scale);
                }
            }
        } else {
            for (int j = 0; j < out; j++) {
                double pos = (j + 0.5) * in / out - 0.5;
                int i0 = (int) Math.floor(pos);
                double f = pos - i0;
                index[j] = new int[] {clamp(i0, in), clamp(i0 + 1, in)};
                weight[j] = new float[] {(float) (1 - f), (float) f};
            }
        }
        return new Axis(index, weight, in, out);
    }

    private static int clamp(int i, int n) {
        return i < 0 ? 0 : Math.min(n - 1, i);
    }
}
