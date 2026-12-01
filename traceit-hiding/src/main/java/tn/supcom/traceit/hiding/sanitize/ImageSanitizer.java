package tn.supcom.traceit.hiding.sanitize;

import jakarta.enterprise.context.ApplicationScoped;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.ImageInputStream;
import javax.imageio.stream.ImageOutputStream;
import javax.imageio.stream.MemoryCacheImageInputStream;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.color.ColorSpace;
import java.awt.image.BufferedImage;
import java.awt.image.Raster;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Anti-bomb image gate (C-S1.1). Every uploaded image goes through {@link #sanitize}
 * before any other processing (watermark, hash, storage).
 *
 * <p>The order of the checks is mandatory, from the cheapest to the most expensive:
 * <ol>
 *   <li>size bounded to {@value #MAX_BYTES} bytes, measured while reading
 *       ({@link #readBounded}), never trusted from Content-Length: 413;</li>
 *   <li>magic bytes (PNG or JPEG only), consistent with the file extension: 415;</li>
 *   <li>dimensions read from the header WITHOUT decoding: 413 above
 *       {@value #MAX_SIDE} px or {@value #MAX_PIXELS} pixels, 422 below
 *       {@value #MIN_SIDE} px (too small to carry the watermark);</li>
 *   <li>structural walk (CRC, chunk/segment order, nothing after IEND/EOI) and removal
 *       of metadata before decoding: 415/422;</li>
 *   <li>only then decoding, with the JDK decoders only (no third-party ImageIO plugin),
 *       followed by a server-side re-encoding that strips EXIF/XMP/IPTC.</li>
 * </ol>
 * Decoding must run inside the bounded pool ({@code ImageBulkhead}), see the module README.
 */
@ApplicationScoped
public class ImageSanitizer {

    public static final int MAX_BYTES = 10 * 1024 * 1024;
    public static final int MAX_SIDE = 4096;
    public static final int MIN_SIDE = 256;
    public static final long MAX_PIXELS = 16_700_000L;

    private static final float JPEG_REENCODE_QUALITY = 0.95f;
    private static final String JDK_PLUGIN_PACKAGE = "com.sun.imageio.plugins.";

    static {
        // No temporary files: ImageIO would otherwise spill streams to java.io.tmpdir.
        ImageIO.setUseCache(false);
    }

    /**
     * Reads at most {@code maxBytes} bytes and stops as soon as the limit is crossed,
     * whatever the client announced.
     *
     * @throws ImageRejectedException (413) when the stream is longer than {@code maxBytes}
     */
    public static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBytes, 64 * 1024));
        byte[] buffer = new byte[8192];
        long total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw ImageRejectedException.tooLarge("upload above the byte limit");
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    /** Reads the stream with the {@value #MAX_BYTES} limit, then sanitizes it. */
    public CleanImage sanitize(InputStream in, String fileName) throws IOException {
        return sanitize(readBounded(in, MAX_BYTES), fileName);
    }

    /** Sanitizes bytes whose file name is unknown (the content alone decides). */
    public CleanImage sanitize(byte[] data) {
        return sanitize(data, null);
    }

    /**
     * @param fileName name given by the client, or null; when present its extension must
     *                 match the content (a JPEG renamed ".png" is refused)
     */
    public CleanImage sanitize(byte[] data, String fileName) {
        Objects.requireNonNull(data, "data");
        // 1. size
        if (data.length > MAX_BYTES) {
            throw ImageRejectedException.tooLarge("upload above the byte limit");
        }
        // 2. magic bytes and extension
        ImageFormat format = ImageFormat.fromMagic(data);
        if (format == null) {
            throw ImageRejectedException.unsupported("magic bytes are not PNG or JPEG");
        }
        if (fileName != null && ImageFormat.fromFileName(fileName) != format) {
            throw ImageRejectedException.unsupported("extension does not match the content");
        }
        // 3. dimensions from the header, then 4. structure
        byte[] cleaned;
        int width;
        int height;
        if (format == ImageFormat.PNG) {
            PngStructure.Header header = PngStructure.readHeader(data);
            width = header.width();
            height = header.height();
            checkDimensions(width, height);
            cleaned = PngStructure.whitelist(data);
        } else {
            JpegStructure.Result result = JpegStructure.clean(data);
            width = result.width();
            height = result.height();
            checkDimensions(width, height);
            cleaned = result.bytes();
        }
        // 5. decode, normalise, re-encode
        BufferedImage decoded = decode(cleaned, format, width, height);
        BufferedImage normalised = normalise(decoded, format);
        byte[] encoded = encode(normalised, format);
        return new CleanImage(normalised, sha256Hex(encoded), format, encoded);
    }

    static void checkDimensions(long width, long height) {
        if (width > MAX_SIDE || height > MAX_SIDE || width * height > MAX_PIXELS) {
            throw ImageRejectedException.tooLarge("declared dimensions above the limit");
        }
        if (width < MIN_SIDE || height < MIN_SIDE) {
            throw ImageRejectedException.malformed("image too small to be watermarked");
        }
    }

    private static BufferedImage decode(byte[] bytes, ImageFormat format, int width, int height) {
        ImageReader reader = jdkReader(format);
        AtomicBoolean warned = new AtomicBoolean();
        reader.addIIOReadWarningListener((source, warning) -> warned.set(true));
        try (ImageInputStream in = new MemoryCacheImageInputStream(new ByteArrayInputStream(bytes))) {
            reader.setInput(in, true, true); // forward only, ignore metadata
            if (reader.getWidth(0) != width || reader.getHeight(0) != height) {
                throw ImageRejectedException.malformed("decoder disagrees with the header");
            }
            BufferedImage image = reader.read(0);
            if (warned.get() || image.getWidth() != width || image.getHeight() != height) {
                // e.g. "premature end of data segment": the decoder would invent grey pixels
                throw ImageRejectedException.malformed("corrupted image data");
            }
            return image;
        } catch (ImageRejectedException e) {
            throw e;
        } catch (IOException | RuntimeException e) {
            // Decoder failures on hostile input are expected; no detail leaves this method.
            throw ImageRejectedException.malformed("decoder failure");
        } finally {
            reader.dispose();
        }
    }

    /** Copies the pixels into a plain RGB (or ARGB) image, leaving every colour model behind. */
    static BufferedImage normalise(BufferedImage src, ImageFormat format) {
        int w = src.getWidth();
        int h = src.getHeight();
        boolean alpha = format == ImageFormat.PNG && src.getColorModel().hasAlpha();
        BufferedImage out = new BufferedImage(w, h, alpha ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        int[] row = new int[w];
        if (src.getColorModel().getColorSpace().getType() == ColorSpace.TYPE_GRAY) {
            // Copy grey samples as they are: going through the colour model would apply the
            // "linear grey" conversion of Java2D and brighten the image.
            Raster raster = src.getRaster();
            int bits = src.getColorModel().getComponentSize(0);
            int max = (1 << bits) - 1;
            int[] grey = new int[w];
            int[] opacity = new int[w];
            for (int y = 0; y < h; y++) {
                raster.getSamples(0, y, w, 1, 0, grey);
                if (alpha) {
                    raster.getSamples(0, y, w, 1, 1, opacity);
                }
                for (int x = 0; x < w; x++) {
                    int g = (grey[x] * 255 + max / 2) / max;
                    int a = alpha ? (opacity[x] * 255 + max / 2) / max : 255;
                    row[x] = (a << 24) | (g << 16) | (g << 8) | g;
                }
                out.setRGB(0, y, w, 1, row, 0, w);
            }
        } else {
            for (int y = 0; y < h; y++) {
                src.getRGB(0, y, w, 1, row, 0, w);
                out.setRGB(0, y, w, 1, row, 0, w);
            }
        }
        return out;
    }

    /** Encodes with the JDK writer: PNG lossless, JPEG at quality 0.95. */
    public static byte[] encode(BufferedImage image, ImageFormat format) {
        ImageWriter writer = jdkWriter(format);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ImageOutputStream out = new MemoryCacheImageOutputStream(bytes)) {
            writer.setOutput(out);
            ImageWriteParam param = writer.getDefaultWriteParam();
            if (format == ImageFormat.JPEG) {
                param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
                param.setCompressionQuality(JPEG_REENCODE_QUALITY);
            }
            writer.write(null, new IIOImage(image, null, null), param);
        } catch (IOException e) {
            throw new UncheckedIOException("in-memory image encoding failed", e);
        } finally {
            writer.dispose();
        }
        return bytes.toByteArray();
    }

    private static ImageReader jdkReader(ImageFormat format) {
        Iterator<ImageReader> readers = ImageIO.getImageReadersByFormatName(format.imageIoName());
        while (readers.hasNext()) {
            ImageReader reader = readers.next();
            if (reader.getClass().getName().startsWith(JDK_PLUGIN_PACKAGE)) {
                return reader;
            }
            reader.dispose();
        }
        throw new IllegalStateException("JDK " + format + " decoder not available");
    }

    private static ImageWriter jdkWriter(ImageFormat format) {
        Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName(format.imageIoName());
        while (writers.hasNext()) {
            ImageWriter writer = writers.next();
            if (writer.getClass().getName().startsWith(JDK_PLUGIN_PACKAGE)) {
                return writer;
            }
            writer.dispose();
        }
        throw new IllegalStateException("JDK " + format + " encoder not available");
    }

    static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
