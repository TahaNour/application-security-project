package tn.supcom.traceit.hiding.watermark;

/**
 * CRC-16/CCITT-FALSE (polynomial 0x1021, initial value 0xFFFF, no reflection).
 * Check value: crc("123456789") = 0x29B1.
 *
 * It is the integrity check of the watermark message: after BCH decoding, a CRC
 * mismatch means "undetermined", never a random identifier (SEC-MARK, false positives).
 */
final class Crc16 {

    private Crc16() { }

    static int compute(byte[] data, int offset, int length) {
        int crc = 0xFFFF;
        for (int i = offset; i < offset + length; i++) {
            crc ^= (data[i] & 0xFF) << 8;
            for (int bit = 0; bit < 8; bit++) {
                crc = (crc & 0x8000) != 0 ? (crc << 1) ^ 0x1021 : crc << 1;
                crc &= 0xFFFF;
            }
        }
        return crc;
    }
}
