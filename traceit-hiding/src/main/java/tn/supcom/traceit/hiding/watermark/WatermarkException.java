package tn.supcom.traceit.hiding.watermark;

/**
 * The image cannot carry a readable watermark (for example a flat, saturated image).
 * Fail-closed: no certificate must be issued for such an image. Maps to HTTP 422.
 */
public class WatermarkException extends RuntimeException {

    public WatermarkException(String logMessage) {
        super(logMessage, null, false, false);
    }

    public int status() {
        return 422;
    }
}
