package tn.supcom.traceit.hiding.sanitize;

import java.util.Locale;

/** The only two image formats accepted by TraceIT (SEC-FICH-01). */
public enum ImageFormat {
    PNG("png"),
    JPEG("jpeg");

    private final String imageIoName;

    ImageFormat(String imageIoName) {
        this.imageIoName = imageIoName;
    }

    /** Format name understood by {@code javax.imageio}. */
    public String imageIoName() {
        return imageIoName;
    }

    /**
     * Format announced by a file name extension, or {@code null} when the extension is
     * missing or not one of ours. Only the last extension counts ("a.png.jpg" is a JPEG).
     */
    static ImageFormat fromFileName(String fileName) {
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return null;
        }
        return switch (fileName.substring(dot + 1).toLowerCase(Locale.ROOT)) {
            case "png" -> PNG;
            case "jpg", "jpeg" -> JPEG;
            default -> null;
        };
    }

    /** Format given by the magic bytes, or {@code null} for anything else. */
    static ImageFormat fromMagic(byte[] data) {
        if (data.length >= 8
                && (data[0] & 0xFF) == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G'
                && data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A) {
            return PNG;
        }
        if (data.length >= 3
                && (data[0] & 0xFF) == 0xFF && (data[1] & 0xFF) == 0xD8 && (data[2] & 0xFF) == 0xFF) {
            return JPEG;
        }
        return null;
    }
}
