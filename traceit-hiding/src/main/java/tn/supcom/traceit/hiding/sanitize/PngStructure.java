package tn.supcom.traceit.hiding.sanitize;

import java.io.ByteArrayOutputStream;
import java.util.Set;
import java.util.zip.CRC32;

/**
 * Byte-level PNG checks done BEFORE any pixel is decoded (C-S1.1, SEC-FICH-01).
 *
 * <ul>
 *   <li>{@link #readHeader} reads the dimensions from IHDR only (no decompression), so a
 *       20 000 x 20 000 "bomb" is refused while it is still a few kilobytes.</li>
 *   <li>{@link #whitelist} walks every chunk: length bounds, CRC, order (IHDR first, IDAT
 *       contiguous, IEND last), and rejects any byte after IEND (PNG + ZIP polyglot).
 *       It returns a copy that only contains IHDR, PLTE, tRNS, IDAT and IEND, so the JDK
 *       decoder never parses text, compressed text, ICC or EXIF chunks.</li>
 * </ul>
 * An unknown CRITICAL chunk (upper-case first letter) is refused because the image could
 * not be rendered faithfully without it. Unknown or unwanted ANCILLARY chunks are dropped:
 * by definition a decoder may ignore them, and the server re-encodes the image anyway.
 */
final class PngStructure {

    record Header(int width, int height, int bitDepth, int colorType) { }

    /** Chunks handed to the decoder. Everything else is dropped or refused. */
    private static final Set<String> KEPT = Set.of("IHDR", "PLTE", "tRNS", "IDAT", "IEND");

    /** Upper bound on the number of chunks, so a file of empty chunks cannot spin the loop. */
    private static final int MAX_CHUNKS = 100_000;

    private static final int SIGNATURE_LENGTH = 8;

    private PngStructure() { }

    /** Reads the IHDR chunk, which must be the first chunk and is 13 bytes long. */
    static Header readHeader(byte[] d) {
        int pos = SIGNATURE_LENGTH;
        if (d.length < pos + 8 + 13 + 4) {
            throw ImageRejectedException.malformed("png: shorter than a header");
        }
        long length = u32(d, pos);
        if (length != 13 || !"IHDR".equals(type(d, pos + 4))) {
            throw ImageRejectedException.malformed("png: first chunk is not a valid IHDR");
        }
        checkCrc(d, pos, 13);
        int data = pos + 8;
        long width = u32(d, data);
        long height = u32(d, data + 4);
        int bitDepth = d[data + 8] & 0xFF;
        int colorType = d[data + 9] & 0xFF;
        int compression = d[data + 10] & 0xFF;
        int filter = d[data + 11] & 0xFF;
        int interlace = d[data + 12] & 0xFF;
        if (width == 0 || height == 0 || width > Integer.MAX_VALUE || height > Integer.MAX_VALUE) {
            // Bigger than 2^31 cannot be legitimate: treat as a bomb rather than as a typo.
            throw width == 0 || height == 0
                    ? ImageRejectedException.malformed("png: zero dimension")
                    : ImageRejectedException.tooLarge("png: dimension above 2^31");
        }
        if (compression != 0 || filter != 0 || interlace > 1 || !validDepth(colorType, bitDepth)) {
            throw ImageRejectedException.malformed("png: invalid IHDR fields");
        }
        return new Header((int) width, (int) height, bitDepth, colorType);
    }

    /** Validates the whole chunk stream and returns a PNG reduced to the kept chunks. */
    static byte[] whitelist(byte[] d) {
        Header header = readHeader(d);
        ByteArrayOutputStream out = new ByteArrayOutputStream(d.length);
        out.write(d, 0, SIGNATURE_LENGTH);

        int pos = SIGNATURE_LENGTH;
        int chunks = 0;
        boolean seenPlte = false;
        boolean seenIdat = false;
        boolean idatClosed = false;
        boolean seenIend = false;
        String previous = null;

        while (pos < d.length) {
            if (++chunks > MAX_CHUNKS) {
                throw ImageRejectedException.malformed("png: too many chunks");
            }
            if (d.length - pos < 12) {
                throw ImageRejectedException.malformed("png: truncated chunk header");
            }
            long length = u32(d, pos);
            if (length > d.length - pos - 12L) {
                throw ImageRejectedException.malformed("png: chunk longer than the file");
            }
            String type = type(d, pos + 4);
            if (type == null) {
                throw ImageRejectedException.malformed("png: invalid chunk type");
            }
            checkCrc(d, pos, (int) length);
            int total = 12 + (int) length;

            boolean critical = Character.isUpperCase(type.charAt(0));
            if (chunks == 1 && !"IHDR".equals(type)) {
                throw ImageRejectedException.malformed("png: IHDR is not first");
            }
            switch (type) {
                case "IHDR" -> {
                    if (chunks != 1) {
                        throw ImageRejectedException.malformed("png: duplicate IHDR");
                    }
                }
                case "PLTE" -> {
                    if (seenPlte || seenIdat) {
                        throw ImageRejectedException.malformed("png: misplaced PLTE");
                    }
                    seenPlte = true;
                }
                case "tRNS" -> {
                    if (seenIdat) {
                        throw ImageRejectedException.malformed("png: misplaced tRNS");
                    }
                }
                case "IDAT" -> {
                    if (idatClosed) {
                        throw ImageRejectedException.malformed("png: IDAT chunks are not contiguous");
                    }
                    seenIdat = true;
                }
                case "IEND" -> {
                    if (length != 0) {
                        throw ImageRejectedException.malformed("png: IEND with data");
                    }
                    seenIend = true;
                }
                default -> {
                    if (critical) {
                        throw ImageRejectedException.unsupported("png: unknown critical chunk");
                    }
                }
            }
            if (seenIdat && !"IDAT".equals(type) && "IDAT".equals(previous)) {
                idatClosed = true;
            }
            if (KEPT.contains(type)) {
                out.write(d, pos, total);
            }
            previous = type;
            pos += total;
            if (seenIend) {
                break;
            }
        }

        if (!seenIend) {
            throw ImageRejectedException.malformed("png: truncated, no IEND");
        }
        if (pos != d.length) {
            // Anything after IEND is how PNG + ZIP (or PNG + script) polyglots are built.
            throw ImageRejectedException.unsupported("png: data after IEND");
        }
        if (!seenIdat) {
            throw ImageRejectedException.malformed("png: no image data");
        }
        if (header.colorType() == 3 && !seenPlte) {
            throw ImageRejectedException.malformed("png: palette image without PLTE");
        }
        return out.toByteArray();
    }

    private static boolean validDepth(int colorType, int bitDepth) {
        return switch (colorType) {
            case 0 -> bitDepth == 1 || bitDepth == 2 || bitDepth == 4 || bitDepth == 8 || bitDepth == 16;
            case 3 -> bitDepth == 1 || bitDepth == 2 || bitDepth == 4 || bitDepth == 8;
            case 2, 4, 6 -> bitDepth == 8 || bitDepth == 16;
            default -> false;
        };
    }

    private static void checkCrc(byte[] d, int chunkStart, int length) {
        CRC32 crc = new CRC32();
        crc.update(d, chunkStart + 4, 4 + length);
        if (crc.getValue() != u32(d, chunkStart + 8 + length)) {
            throw ImageRejectedException.malformed("png: bad chunk CRC");
        }
    }

    /** Chunk type as a 4-letter string, or null when it is not 4 ASCII letters. */
    private static String type(byte[] d, int off) {
        char[] c = new char[4];
        for (int i = 0; i < 4; i++) {
            int b = d[off + i] & 0xFF;
            if (!((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z'))) {
                return null;
            }
            c[i] = (char) b;
        }
        return new String(c);
    }

    private static long u32(byte[] d, int off) {
        return ((long) (d[off] & 0xFF) << 24) | ((d[off + 1] & 0xFF) << 16)
                | ((d[off + 2] & 0xFF) << 8) | (d[off + 3] & 0xFF);
    }
}
