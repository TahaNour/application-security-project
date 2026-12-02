package tn.supcom.traceit.hiding.sanitize;

import java.awt.image.BufferedImage;

/**
 * Result of {@link ImageSanitizer#sanitize}: a decoded image that passed every check.
 *
 * @param image   decoded pixels, normalised to {@code TYPE_INT_RGB} (or {@code TYPE_INT_ARGB}
 *                for a PNG with transparency)
 * @param sha256  lowercase hex SHA-256 of {@code encoded}
 * @param format  format of the upload, and of {@code encoded}
 * @param encoded the image re-encoded by the server: no EXIF, XMP, IPTC, text chunk,
 *                ICC profile or trailing data survives (SEC-CONF-05, TS-27)
 */
public record CleanImage(BufferedImage image, String sha256, ImageFormat format, byte[] encoded) {

    public CleanImage {
        encoded = encoded.clone();
    }

    @Override
    public byte[] encoded() {
        return encoded.clone();
    }
}
