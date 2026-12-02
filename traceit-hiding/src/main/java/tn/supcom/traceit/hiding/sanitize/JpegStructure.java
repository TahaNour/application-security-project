package tn.supcom.traceit.hiding.sanitize;

import java.io.ByteArrayOutputStream;

/**
 * Byte-level JPEG walk done BEFORE decoding (C-S1.1, SEC-FICH-01).
 *
 * <ul>
 *   <li>reads the dimensions from the SOF segment (no pixel is decoded);</li>
 *   <li>accepts only 8-bit baseline, extended or progressive Huffman JPEG with 1 or 3
 *       components (arithmetic, lossless, hierarchical, 12-bit and CMYK are refused);</li>
 *   <li>bounds the number of scans: a progressive JPEG with thousands of tiny scans is
 *       a known CPU exhaustion trick;</li>
 *   <li>refuses any byte after EOI (JPEG + ZIP polyglot);</li>
 *   <li>returns a copy WITHOUT APP1..APP13, APP15 and COM segments, so EXIF, XMP, IPTC,
 *       ICC profiles and comments never reach the decoder. APP0 (JFIF) and APP14 (Adobe)
 *       are kept because they tell the decoder which colour transform to apply.</li>
 * </ul>
 */
final class JpegStructure {

    record Result(byte[] bytes, int width, int height) { }

    static final int MAX_SCANS = 100;

    private static final int SOI = 0xD8;
    private static final int EOI = 0xD9;
    private static final int SOS = 0xDA;
    private static final int APP0 = 0xE0;
    private static final int APP14 = 0xEE;
    private static final int COM = 0xFE;

    private JpegStructure() { }

    static Result clean(byte[] d) {
        int n = d.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream(n);
        out.write(0xFF);
        out.write(SOI);

        int pos = 2;
        int width = 0;
        int height = 0;
        boolean frame = false;
        int scans = 0;

        while (true) {
            if (pos >= n || (d[pos] & 0xFF) != 0xFF) {
                throw ImageRejectedException.malformed("jpeg: marker expected");
            }
            while (pos < n && (d[pos] & 0xFF) == 0xFF) {
                pos++; // fill bytes
            }
            if (pos >= n) {
                throw ImageRejectedException.malformed("jpeg: truncated");
            }
            int marker = d[pos++] & 0xFF;
            if (marker == EOI) {
                out.write(0xFF);
                out.write(EOI);
                break;
            }
            if (marker == SOI || marker == 0x00 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
                throw ImageRejectedException.malformed("jpeg: unexpected marker");
            }
            if (n - pos < 2) {
                throw ImageRejectedException.malformed("jpeg: truncated segment");
            }
            int len = ((d[pos] & 0xFF) << 8) | (d[pos + 1] & 0xFF);
            if (len < 2 || len > n - pos) {
                throw ImageRejectedException.malformed("jpeg: bad segment length");
            }
            int segStart = pos - 2; // includes FF and the marker byte

            if (isSof(marker)) {
                if (frame) {
                    throw ImageRejectedException.malformed("jpeg: several frames");
                }
                if (marker != 0xC0 && marker != 0xC1 && marker != 0xC2) {
                    throw ImageRejectedException.unsupported("jpeg: unsupported coding process");
                }
                if (len < 8) {
                    throw ImageRejectedException.malformed("jpeg: short SOF");
                }
                int precision = d[pos + 2] & 0xFF;
                height = ((d[pos + 3] & 0xFF) << 8) | (d[pos + 4] & 0xFF);
                width = ((d[pos + 5] & 0xFF) << 8) | (d[pos + 6] & 0xFF);
                int components = d[pos + 7] & 0xFF;
                if (precision != 8) {
                    throw ImageRejectedException.unsupported("jpeg: precision is not 8 bits");
                }
                if (width == 0 || height == 0) {
                    throw ImageRejectedException.malformed("jpeg: zero dimension (DNL)");
                }
                if (components != 1 && components != 3) {
                    throw ImageRejectedException.unsupported("jpeg: not grey or YCbCr");
                }
                frame = true;
                out.write(d, segStart, len + 2);
                pos += len;
            } else if (marker == SOS) {
                if (!frame) {
                    throw ImageRejectedException.malformed("jpeg: scan before frame");
                }
                if (++scans > MAX_SCANS) {
                    throw ImageRejectedException.malformed("jpeg: too many scans");
                }
                out.write(d, segStart, len + 2);
                pos += len;
                int dataStart = pos;
                pos = endOfEntropyData(d, pos);
                out.write(d, dataStart, pos - dataStart);
            } else if (marker >= APP0 && marker <= 0xEF || marker == COM) {
                if (marker == APP0 || marker == APP14) {
                    out.write(d, segStart, len + 2);
                }
                pos += len; // every other application segment and comments are dropped
            } else if (marker == 0xC4 || marker == 0xDB || marker == 0xDD) {
                out.write(d, segStart, len + 2); // DHT, DQT, DRI
                pos += len;
            } else {
                throw ImageRejectedException.unsupported("jpeg: unsupported marker");
            }
        }

        if (pos != n) {
            throw ImageRejectedException.unsupported("jpeg: data after EOI");
        }
        if (!frame || scans == 0) {
            throw ImageRejectedException.malformed("jpeg: no frame or no scan");
        }
        return new Result(out.toByteArray(), width, height);
    }

    /** SOF0..SOF15 except DHT (C4), JPG (C8) and DAC (CC). */
    private static boolean isSof(int m) {
        return m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC;
    }

    /**
     * Skips entropy-coded data: FF 00 is a stuffed byte, FF D0..D7 are restart markers,
     * any other FF xx starts the next segment.
     */
    private static int endOfEntropyData(byte[] d, int pos) {
        int n = d.length;
        while (true) {
            if (pos >= n - 1) {
                throw ImageRejectedException.malformed("jpeg: truncated scan");
            }
            if ((d[pos] & 0xFF) != 0xFF) {
                pos++;
                continue;
            }
            int next = d[pos + 1] & 0xFF;
            if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
                pos += 2;
            } else if (next == 0xFF) {
                pos++; // fill byte before a marker
            } else {
                return pos;
            }
        }
    }
}
