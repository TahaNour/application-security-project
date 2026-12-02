package tn.supcom.traceit.hiding.watermark;

/**
 * Orthonormal 8x8 DCT-II with a precomputed cosine table.
 *
 * C[k][n] = a(k) cos((2n + 1) k pi / 16), a(0) = sqrt(1/8), a(k) = 1/2 otherwise.
 * Because the transform is orthonormal, changing ONE coefficient (u, v) by d changes
 * pixel (r, c) by d * C[u][r] * C[v][c]: the QIM engine uses that to avoid full
 * forward/inverse transforms.
 */
public final class Dct8 {

    static final double[][] C = new double[8][8];

    static {
        for (int k = 0; k < 8; k++) {
            double a = k == 0 ? Math.sqrt(1.0 / 8) : 0.5;
            for (int n = 0; n < 8; n++) {
                C[k][n] = a * Math.cos((2 * n + 1) * k * Math.PI / 16);
            }
        }
    }

    private Dct8() { }

    /** in[r * 8 + c] (pixels) to out[u * 8 + v] (coefficients). */
    public static void forward(double[] in, double[] out) {
        double[] tmp = new double[64];
        for (int r = 0; r < 8; r++) {
            for (int v = 0; v < 8; v++) {
                double s = 0;
                for (int c = 0; c < 8; c++) {
                    s += C[v][c] * in[r * 8 + c];
                }
                tmp[r * 8 + v] = s;
            }
        }
        for (int u = 0; u < 8; u++) {
            for (int v = 0; v < 8; v++) {
                double s = 0;
                for (int r = 0; r < 8; r++) {
                    s += C[u][r] * tmp[r * 8 + v];
                }
                out[u * 8 + v] = s;
            }
        }
    }

    /** Inverse of {@link #forward}. */
    public static void inverse(double[] in, double[] out) {
        double[] tmp = new double[64];
        for (int u = 0; u < 8; u++) {
            for (int c = 0; c < 8; c++) {
                double s = 0;
                for (int v = 0; v < 8; v++) {
                    s += C[v][c] * in[u * 8 + v];
                }
                tmp[u * 8 + c] = s;
            }
        }
        for (int r = 0; r < 8; r++) {
            for (int c = 0; c < 8; c++) {
                double s = 0;
                for (int u = 0; u < 8; u++) {
                    s += C[u][r] * tmp[u * 8 + c];
                }
                out[r * 8 + c] = s;
            }
        }
    }
}
