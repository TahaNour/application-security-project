package tn.supcom.traceit.audit;

/**
 * Prevents log injection (forged log lines through CR/LF) and unbounded values.
 * Every value that comes from a user must go through {@link #clean(String)}
 * before it is logged or stored in an audit event.
 */
public final class LogSanitizer {

    private static final int MAX_LENGTH = 200;

    private LogSanitizer() {
    }

    public static String clean(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(value.length(), MAX_LENGTH));
        for (int i = 0; i < value.length() && out.length() < MAX_LENGTH; i++) {
            char c = value.charAt(i);
            int type = Character.getType(c);
            boolean lineBreakOrControl = Character.isISOControl(c)
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR;
            out.append(lineBreakOrControl ? '_' : c);
        }
        return out.toString();
    }
}
