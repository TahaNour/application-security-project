package tn.supcom.traceit.crypto.signing;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Ownership certificate of a visual (C-S2.2): {visualId, sha256, organisationId,
 * timestamp, kid}. All fields are strings, so the canonical JSON is unambiguous.
 *
 * @param visualId       UUID of the visual
 * @param sha256         lowercase hex SHA-256 of the stored (marked) image
 * @param organisationId UUID of the owning organisation
 * @param timestamp      issue time, ISO-8601 UTC to the second (server clock, NTP-synced)
 * @param kid            identifier of the signing key
 */
public record OwnershipCertificate(String visualId, String sha256, String organisationId,
                                   String timestamp, String kid) {

    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    public OwnershipCertificate {
        if (visualId == null || !UUID.matcher(visualId).matches()) {
            throw new IllegalArgumentException("visualId must be a lowercase UUID");
        }
        if (organisationId == null || !UUID.matcher(organisationId).matches()) {
            throw new IllegalArgumentException("organisationId must be a lowercase UUID");
        }
        if (sha256 == null || !SHA256.matcher(sha256).matches()) {
            throw new IllegalArgumentException("sha256 must be 64 lowercase hex characters");
        }
        if (kid == null || kid.isBlank() || kid.length() > 64) {
            throw new IllegalArgumentException("kid is required");
        }
        try {
            Instant.parse(timestamp);
        } catch (DateTimeParseException | NullPointerException e) {
            throw new IllegalArgumentException("timestamp must be ISO-8601 UTC");
        }
    }

    Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("visualId", visualId);
        m.put("sha256", sha256);
        m.put("organisationId", organisationId);
        m.put("timestamp", timestamp);
        m.put("kid", kid);
        return m;
    }

    static OwnershipCertificate fromMap(Map<?, ?> m) {
        if (m.size() != 5) {
            throw new IllegalArgumentException("certificate must have exactly 5 fields");
        }
        return new OwnershipCertificate(str(m, "visualId"), str(m, "sha256"), str(m, "organisationId"),
                str(m, "timestamp"), str(m, "kid"));
    }

    /** The exact bytes that are signed: RFC 8785 canonical JSON, UTF-8. */
    public byte[] canonicalBytes() {
        return Jcs.serialize(toMap()).getBytes(StandardCharsets.UTF_8);
    }

    private static String str(Map<?, ?> m, String name) {
        if (!(m.get(name) instanceof String s)) {
            throw new IllegalArgumentException("field " + name + " must be a string");
        }
        return s;
    }
}
