package tn.supcom.traceit.hiding.watermark;

/**
 * The 64-bit watermark message (C-S2.1): 48 bits of work identifier followed by a
 * 16-bit CRC of those 48 bits, big-endian.
 *
 * <pre>
 *   byte 0..5 : work id (0 .. 2^48 - 1)
 *   byte 6..7 : CRC-16/CCITT-FALSE(bytes 0..5)
 * </pre>
 * {@link tn.supcom.traceit.hiding.WatermarkEngine#embed} only accepts payloads built
 * here, and {@code extract} only returns payloads whose CRC is correct.
 */
public final class WatermarkPayload {

    public static final int LENGTH = 8;
    public static final long MAX_WORK_ID = (1L << 48) - 1;

    private WatermarkPayload() { }

    /** Builds the 8-byte payload for a 48-bit work identifier. */
    public static byte[] of(long workId) {
        if (workId < 0 || workId > MAX_WORK_ID) {
            throw new IllegalArgumentException("work id must fit in 48 bits");
        }
        byte[] p = new byte[LENGTH];
        for (int i = 0; i < 6; i++) {
            p[i] = (byte) (workId >>> (8 * (5 - i)));
        }
        int crc = Crc16.compute(p, 0, 6);
        p[6] = (byte) (crc >>> 8);
        p[7] = (byte) crc;
        return p;
    }

    /** True when the payload has 8 bytes and a correct CRC. */
    public static boolean isValid(byte[] payload) {
        if (payload == null || payload.length != LENGTH) {
            return false;
        }
        int crc = Crc16.compute(payload, 0, 6);
        return payload[6] == (byte) (crc >>> 8) && payload[7] == (byte) crc;
    }

    /** The 48-bit work identifier of a valid payload. */
    public static long workId(byte[] payload) {
        if (!isValid(payload)) {
            throw new IllegalArgumentException("invalid watermark payload");
        }
        long id = 0;
        for (int i = 0; i < 6; i++) {
            id = (id << 8) | (payload[i] & 0xFF);
        }
        return id;
    }

    static long toLong(byte[] payload) {
        long v = 0;
        for (byte b : payload) {
            v = (v << 8) | (b & 0xFF);
        }
        return v;
    }

    static byte[] fromLong(long v) {
        byte[] p = new byte[LENGTH];
        for (int i = 0; i < LENGTH; i++) {
            p[i] = (byte) (v >>> (8 * (LENGTH - 1 - i)));
        }
        return p;
    }
}
