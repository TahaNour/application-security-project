package tn.supcom.traceit.hiding.sanitize;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.TestImages;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.zip.CRC32;
import java.util.zip.DeflaterOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * C-S1.1: every hostile file of the roadmap is generated here, in memory.
 * Expected statuses: 413 too large, 415 wrong type, 422 malformed.
 */
class ImageSanitizerTest {

    private final ImageSanitizer sanitizer = new ImageSanitizer();

    // ------------------------------------------------------------------ accepted

    @Test
    void acceptsAPngAndReEncodesIt() throws Exception {
        BufferedImage source = TestImages.natural(1, 300, 280);
        CleanImage clean = sanitizer.sanitize(TestImages.png(source), "photo.PNG");
        assertEquals(ImageFormat.PNG, clean.format());
        assertEquals(300, clean.image().getWidth());
        assertEquals(280, clean.image().getHeight());
        assertEquals(BufferedImage.TYPE_INT_RGB, clean.image().getType());
        assertEquals(sha256(clean.encoded()), clean.sha256());
        int[] expected = source.getRGB(0, 0, 300, 280, null, 0, 300);
        assertArrayEquals(expected, clean.image().getRGB(0, 0, 300, 280, null, 0, 300), "PNG is lossless");
    }

    @Test
    void acceptsAJpegAndStripsExif() {
        byte[] jpeg = TestImages.jpeg(TestImages.natural(2, 320, 256), 0.9f);
        byte[] secret = "Exif\0\0GPS 36.8065N 10.1815E serial=CAM-123".getBytes(StandardCharsets.ISO_8859_1);
        byte[] withExif = insertJpegSegment(jpeg, 0xE1, secret);
        CleanImage clean = sanitizer.sanitize(withExif, "IMG_0001.jpg");
        assertEquals(ImageFormat.JPEG, clean.format());
        String encoded = new String(clean.encoded(), StandardCharsets.ISO_8859_1);
        assertFalse(encoded.contains("Exif"));
        assertFalse(encoded.contains("CAM-123"));
    }

    @Test
    void greyPngKeepsItsValues() {
        BufferedImage grey = new BufferedImage(256, 256, BufferedImage.TYPE_BYTE_GRAY);
        byte[] samples = new byte[256 * 256];
        Arrays.fill(samples, (byte) 100);
        grey.getRaster().setDataElements(0, 0, 256, 256, samples);
        CleanImage clean = sanitizer.sanitize(TestImages.png(grey));
        assertEquals(0x646464, clean.image().getRGB(10, 10) & 0xFFFFFF);
    }

    @Test
    void ancillaryTextChunksAreDroppedBeforeDecoding() throws IOException {
        byte[] png = TestImages.png(TestImages.natural(3, 256, 256));
        byte[] trap = "Comment\0<script>alert(1)</script>".getBytes(StandardCharsets.ISO_8859_1);
        byte[] withText = insertPngChunkAfterIhdr(png, "tEXt", trap);
        CleanImage clean = sanitizer.sanitize(withText, "a.png");
        String encoded = new String(clean.encoded(), StandardCharsets.ISO_8859_1);
        assertFalse(encoded.contains("tEXt"));
        assertFalse(encoded.contains("<script>"));
    }

    // ------------------------------------------------------------------ 413

    @Test
    void decompressionBombIsRejectedQuicklyWithoutOutOfMemory() throws IOException {
        byte[] bomb = pngBomb(20_000, 20_000);
        assertTrue(bomb.length < 200_000, "the bomb is a small file: " + bomb.length);
        long start = System.nanoTime();
        ImageRejectedException e = assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(bomb, "bomb.png"));
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertEquals(413, e.status());
        assertTrue(millis < 2000, "rejected in " + millis + " ms");
    }

    @Test
    void secFich02FiftyThousandSquaredPngIsRejectedAndTheHeapStaysStable() throws IOException {
        // Header of a 50 000 x 50 000 grey PNG (2.5 Gpx) followed by a short, valid IDAT:
        // the dimensions alone must stop it, the pixel data is never read.
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[] {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A});
        writeChunk(out, "IHDR", ByteBuffer.allocate(13).putInt(50_000).putInt(50_000)
                .put((byte) 8).put((byte) 0).put((byte) 0).put((byte) 0).put((byte) 0).array());
        ByteArrayOutputStream idat = new ByteArrayOutputStream();
        try (DeflaterOutputStream z = new DeflaterOutputStream(idat)) {
            z.write(new byte[50_001]); // first row only
        }
        writeChunk(out, "IDAT", idat.toByteArray());
        writeChunk(out, "IEND", new byte[0]);
        byte[] bomb = out.toByteArray();

        Runtime rt = Runtime.getRuntime();
        long before = rt.totalMemory() - rt.freeMemory();
        for (int i = 0; i < 20; i++) {
            assertEquals(413, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(bomb, "b.png")).status());
        }
        long grown = (rt.totalMemory() - rt.freeMemory()) - before;
        assertTrue(grown < 64L * 1024 * 1024, "heap grew by " + grown + " bytes");
    }

    @Test
    void uploadAboveTenMegabytesIsRejectedWhileReading() {
        byte[] big = new byte[ImageSanitizer.MAX_BYTES + 1];
        ImageRejectedException e = assertThrows(ImageRejectedException.class,
                () -> ImageSanitizer.readBounded(new ByteArrayInputStream(big), ImageSanitizer.MAX_BYTES));
        assertEquals(413, e.status());
        assertEquals(413, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(big)).status());
    }

    @Test
    void imageWiderThan4096IsRejected() {
        byte[] png = TestImages.png(new BufferedImage(4097, 256, BufferedImage.TYPE_INT_RGB));
        assertEquals(413, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(png)).status());
    }

    // ------------------------------------------------------------------ 415

    @Test
    void jpegRenamedPngIsRejected() {
        byte[] jpeg = TestImages.jpeg(TestImages.natural(4, 256, 256), 0.9f);
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(jpeg, "cat.png")).status());
    }

    @Test
    void pngFollowedByAZipIsRejected() {
        byte[] png = TestImages.png(TestImages.natural(5, 256, 256));
        byte[] zip = {'P', 'K', 3, 4, 20, 0, 0, 0, 8, 0, 'e', 'v', 'i', 'l'};
        byte[] polyglot = concat(png, zip);
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(polyglot)).status());
    }

    @Test
    void jpegFollowedByDataIsRejected() {
        byte[] jpeg = TestImages.jpeg(TestImages.natural(6, 256, 256), 0.9f);
        byte[] polyglot = concat(jpeg, "<?php system($_GET['c']); ?>".getBytes(StandardCharsets.US_ASCII));
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(polyglot)).status());
    }

    @Test
    void unknownCriticalChunkIsRejected() throws IOException {
        byte[] png = insertPngChunkAfterIhdr(TestImages.png(TestImages.natural(7, 256, 256)), "QQQQ", new byte[4]);
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(png)).status());
    }

    @Test
    void otherFormatsAreRejected() {
        byte[] gif = "GIF89a....".getBytes(StandardCharsets.US_ASCII);
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(gif)).status());
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(new byte[0])).status());
        byte[] png = TestImages.png(TestImages.natural(8, 256, 256));
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(png, "image.svg")).status());
        assertEquals(415, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(png, "noextension")).status());
    }

    // ------------------------------------------------------------------ 422

    @Test
    void truncatedPngIsRejected() {
        byte[] png = TestImages.png(TestImages.natural(9, 256, 256));
        byte[] truncated = Arrays.copyOf(png, png.length / 2);
        assertEquals(422, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(truncated)).status());
    }

    @Test
    void truncatedJpegIsRejected() {
        byte[] jpeg = TestImages.jpeg(TestImages.natural(10, 256, 256), 0.9f);
        byte[] truncated = Arrays.copyOf(jpeg, jpeg.length / 2);
        assertEquals(422, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(truncated)).status());
    }

    @Test
    void corruptedChunkCrcIsRejected() {
        byte[] png = TestImages.png(TestImages.natural(11, 256, 256));
        png[png.length - 20] ^= 0x55; // inside the last IDAT
        assertEquals(422, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(png)).status());
    }

    @Test
    void imageTooSmallToCarryTheWatermarkIsRejected() {
        byte[] png = TestImages.png(TestImages.natural(12, 255, 300));
        assertEquals(422, assertThrows(ImageRejectedException.class, () -> sanitizer.sanitize(png)).status());
    }

    @Test
    void rejectionMessagesNeverEchoTheInput() {
        byte[] png = TestImages.png(TestImages.natural(13, 256, 256));
        ImageRejectedException e = assertThrows(ImageRejectedException.class,
                () -> sanitizer.sanitize(png, "../../etc/passwd\r\nFAKE.gif"));
        assertFalse(e.getMessage().contains("passwd"));
        assertEquals(0, e.getStackTrace().length, "no stack trace for an expected rejection");
    }

    // ------------------------------------------------------------------ helpers

    /** A real PNG declaring width x height 1-bit grey pixels, all zero: tiny file, huge image. */
    static byte[] pngBomb(int width, int height) throws IOException {
        ByteArrayOutputStream idat = new ByteArrayOutputStream();
        try (DeflaterOutputStream z = new DeflaterOutputStream(idat)) {
            byte[] row = new byte[1 + (width + 7) / 8];
            for (int y = 0; y < height; y++) {
                z.write(row);
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[] {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A});
        writeChunk(out, "IHDR", ByteBuffer.allocate(13).putInt(width).putInt(height)
                .put((byte) 1).put((byte) 0).put((byte) 0).put((byte) 0).put((byte) 0).array());
        writeChunk(out, "IDAT", idat.toByteArray());
        writeChunk(out, "IEND", new byte[0]);
        return out.toByteArray();
    }

    static byte[] insertPngChunkAfterIhdr(byte[] png, String type, byte[] data) throws IOException {
        int afterIhdr = 8 + 8 + 13 + 4;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(png, 0, afterIhdr);
        writeChunk(out, type, data);
        out.write(png, afterIhdr, png.length - afterIhdr);
        return out.toByteArray();
    }

    static void writeChunk(OutputStream out, String type, byte[] data) throws IOException {
        byte[] t = type.getBytes(StandardCharsets.US_ASCII);
        out.write(ByteBuffer.allocate(4).putInt(data.length).array());
        out.write(t);
        out.write(data);
        CRC32 crc = new CRC32();
        crc.update(t);
        crc.update(data);
        out.write(ByteBuffer.allocate(4).putInt((int) crc.getValue()).array());
    }

    static byte[] insertJpegSegment(byte[] jpeg, int marker, byte[] payload) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(jpeg, 0, 2); // SOI
        out.write(0xFF);
        out.write(marker);
        out.write((payload.length + 2) >> 8);
        out.write((payload.length + 2) & 0xFF);
        out.write(payload, 0, payload.length);
        out.write(jpeg, 2, jpeg.length - 2);
        return out.toByteArray();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(data));
    }
}
