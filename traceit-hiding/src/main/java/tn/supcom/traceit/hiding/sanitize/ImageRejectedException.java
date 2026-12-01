package tn.supcom.traceit.hiding.sanitize;

/**
 * An uploaded file was refused by {@link ImageSanitizer}.
 *
 * The message is a short constant that is safe to log (it never contains user data);
 * it must NOT be copied into the HTTP response. The REST layer (B) only uses
 * {@link #status()} to build a generic RFC 9457 problem.
 */
public class ImageRejectedException extends RuntimeException {

    /** Why the file was refused. Each reason maps to exactly one HTTP status. */
    public enum Reason {
        /** More than the allowed bytes, or more pixels than allowed (decompression bomb). */
        TOO_LARGE(413),
        /** Not a PNG/JPEG, extension and content disagree, polyglot, unsupported variant. */
        UNSUPPORTED_TYPE(415),
        /** Looks like a PNG/JPEG but is truncated, corrupted or too small to be marked. */
        MALFORMED(422);

        private final int status;

        Reason(int status) {
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    private final Reason reason;

    public ImageRejectedException(Reason reason, String logMessage) {
        super(logMessage, null, false, false); // no stack trace: this is an expected outcome
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }

    /** HTTP status to return: 413, 415 or 422. */
    public int status() {
        return reason.status();
    }

    static ImageRejectedException tooLarge(String why) {
        return new ImageRejectedException(Reason.TOO_LARGE, why);
    }

    static ImageRejectedException unsupported(String why) {
        return new ImageRejectedException(Reason.UNSUPPORTED_TYPE, why);
    }

    static ImageRejectedException malformed(String why) {
        return new ImageRejectedException(Reason.MALFORMED, why);
    }
}
