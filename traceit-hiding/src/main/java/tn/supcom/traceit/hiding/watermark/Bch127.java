package tn.supcom.traceit.hiding.watermark;

import java.util.OptionalLong;

/**
 * Binary BCH(127, 64) code, correcting up to t = 10 bit errors (C-S2.1).
 *
 * <ul>
 *   <li>Field GF(2^7) built on the primitive polynomial x^7 + x^3 + 1.</li>
 *   <li>Generator g(x) = product of the distinct minimal polynomials of alpha^1..alpha^20
 *       (cyclotomic classes 1, 3, 5, 7, 9, 11, 13, 15, 19; class 9 contains 17), degree 63,
 *       so k = 127 - 63 = 64. It is computed at class loading, not copied from a table.</li>
 *   <li>Systematic encoding: positions 0..62 hold the parity, 63..126 the message
 *       (bit i of the message, from the most significant, at position 63 + i).</li>
 *   <li>Decoding: syndromes S1..S20, Berlekamp-Massey, Chien search. When the error
 *       locator does not have exactly L roots in the field, there are more than t errors
 *       and the decoder FAILS (empty result) instead of guessing.</li>
 * </ul>
 */
final class Bch127 {

    static final int N = 127;
    static final int K = 64;
    static final int T = 10;
    private static final int PARITY = N - K; // 63
    private static final int PRIMITIVE = 0x89; // x^7 + x^3 + 1

    private static final int[] EXP = new int[2 * N];
    private static final int[] LOG = new int[N + 1];
    private static final boolean[] GENERATOR; // coefficients of g(x), index = degree

    static {
        int x = 1;
        for (int i = 0; i < N; i++) {
            EXP[i] = x;
            LOG[x] = i;
            x <<= 1;
            if ((x & 0x80) != 0) {
                x ^= PRIMITIVE;
            }
        }
        for (int i = N; i < 2 * N; i++) {
            EXP[i] = EXP[i - N];
        }
        GENERATOR = buildGenerator();
    }

    private Bch127() { }

    static boolean[] generator() {
        return GENERATOR.clone();
    }

    /** Encodes the 64 message bits (most significant first) into a 127-bit codeword. */
    static boolean[] encode(long message) {
        boolean[] word = new boolean[N];
        for (int i = 0; i < K; i++) {
            word[PARITY + i] = ((message >>> (K - 1 - i)) & 1) == 1;
        }
        boolean[] remainder = word.clone();
        for (int degree = N - 1; degree >= PARITY; degree--) {
            if (remainder[degree]) {
                for (int k = 0; k <= PARITY; k++) {
                    remainder[degree - PARITY + k] ^= GENERATOR[k];
                }
            }
        }
        System.arraycopy(remainder, 0, word, 0, PARITY);
        return word;
    }

    /** Corrects up to 10 errors; empty when the word cannot be decoded reliably. */
    static OptionalLong decode(boolean[] received) {
        if (received.length != N) {
            throw new IllegalArgumentException("codeword must have 127 bits");
        }
        boolean[] word = received.clone();
        int[] syndromes = syndromes(word);
        boolean clean = true;
        for (int j = 1; j <= 2 * T; j++) {
            if (syndromes[j] != 0) {
                clean = false;
                break;
            }
        }
        if (!clean) {
            int[] locator = berlekampMassey(syndromes);
            if (locator == null) {
                return OptionalLong.empty();
            }
            int degree = degree(locator);
            int roots = 0;
            for (int position = 0; position < N; position++) {
                // error at `position` <=> locator(alpha^-position) == 0
                int sum = 0;
                for (int k = 0; k <= degree; k++) {
                    if (locator[k] != 0) {
                        sum ^= mul(locator[k], EXP[(N - (position * k) % N) % N]);
                    }
                }
                if (sum == 0) {
                    word[position] = !word[position];
                    roots++;
                }
            }
            if (roots != degree) {
                return OptionalLong.empty();
            }
            int[] check = syndromes(word);
            for (int j = 1; j <= 2 * T; j++) {
                if (check[j] != 0) {
                    return OptionalLong.empty();
                }
            }
        }
        long message = 0;
        for (int i = 0; i < K; i++) {
            message = (message << 1) | (word[PARITY + i] ? 1 : 0);
        }
        return OptionalLong.of(message);
    }

    private static int[] syndromes(boolean[] word) {
        int[] s = new int[2 * T + 1];
        for (int j = 1; j <= 2 * T; j++) {
            int sum = 0;
            for (int i = 0; i < N; i++) {
                if (word[i]) {
                    sum ^= EXP[(i * j) % N];
                }
            }
            s[j] = sum;
        }
        return s;
    }

    /** Error locator polynomial, or null when more than t errors are detected. */
    private static int[] berlekampMassey(int[] s) {
        int size = 2 * T + 2;
        int[] c = new int[size];
        int[] b = new int[size];
        c[0] = 1;
        b[0] = 1;
        int length = 0;
        int shift = 1;
        int lastDiscrepancy = 1;
        for (int n = 0; n < 2 * T; n++) {
            int d = s[n + 1];
            for (int i = 1; i <= length; i++) {
                d ^= mul(c[i], s[n + 1 - i]);
            }
            if (d == 0) {
                shift++;
                continue;
            }
            int coefficient = mul(d, inverse(lastDiscrepancy));
            if (2 * length <= n) {
                int[] previous = c.clone();
                for (int i = 0; i + shift < size; i++) {
                    c[i + shift] ^= mul(coefficient, b[i]);
                }
                length = n + 1 - length;
                b = previous;
                lastDiscrepancy = d;
                shift = 1;
            } else {
                for (int i = 0; i + shift < size; i++) {
                    c[i + shift] ^= mul(coefficient, b[i]);
                }
                shift++;
            }
        }
        if (length > T || degree(c) != length) {
            return null;
        }
        return c;
    }

    private static boolean[] buildGenerator() {
        int[] g = {1}; // binary polynomial, coefficients 0/1, index = degree
        boolean[] used = new boolean[N];
        for (int i = 1; i <= 2 * T; i++) {
            if (used[i]) {
                continue;
            }
            int[] minimal = {1}; // over GF(128)
            int j = i;
            do {
                used[j] = true;
                minimal = multiplyByLinear(minimal, EXP[j]);
                j = (j * 2) % N;
            } while (j != i);
            for (int coefficient : minimal) {
                if (coefficient > 1) {
                    throw new IllegalStateException("minimal polynomial is not binary");
                }
            }
            g = multiplyBinary(g, minimal);
        }
        if (g.length - 1 != PARITY) {
            throw new IllegalStateException("generator degree is not 63");
        }
        boolean[] out = new boolean[g.length];
        for (int k = 0; k < g.length; k++) {
            out[k] = g[k] == 1;
        }
        return out;
    }

    /** p(x) * (x + a) over GF(128). */
    private static int[] multiplyByLinear(int[] p, int a) {
        int[] r = new int[p.length + 1];
        for (int k = 0; k < p.length; k++) {
            r[k + 1] ^= p[k];
            r[k] ^= mul(a, p[k]);
        }
        return r;
    }

    private static int[] multiplyBinary(int[] a, int[] b) {
        int[] r = new int[a.length + b.length - 1];
        for (int i = 0; i < a.length; i++) {
            if (a[i] == 0) {
                continue;
            }
            for (int j = 0; j < b.length; j++) {
                r[i + j] ^= b[j];
            }
        }
        return r;
    }

    private static int degree(int[] p) {
        for (int k = p.length - 1; k >= 0; k--) {
            if (p[k] != 0) {
                return k;
            }
        }
        return 0;
    }

    private static int mul(int a, int b) {
        if (a == 0 || b == 0) {
            return 0;
        }
        return EXP[LOG[a] + LOG[b]];
    }

    private static int inverse(int a) {
        return EXP[(N - LOG[a]) % N];
    }
}
