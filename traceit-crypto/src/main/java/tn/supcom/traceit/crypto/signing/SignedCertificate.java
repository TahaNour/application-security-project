package tn.supcom.traceit.crypto.signing;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A certificate and its Ed25519 signature (base64url, no padding), exchanged as
 * {@code {"certificate": {...}, "signature": "..."}}. This JSON is what the client
 * downloads and what {@code tools/verify-certificate} checks offline.
 */
public record SignedCertificate(OwnershipCertificate certificate, String signature) {

    public String toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("certificate", certificate.toMap());
        m.put("signature", signature);
        return Jcs.serialize(m);
    }

    /** Strict parsing: exactly the two members, the certificate with its five string fields. */
    public static SignedCertificate parse(String json) {
        if (!(Jcs.parse(json) instanceof Map<?, ?> root) || root.size() != 2
                || !(root.get("certificate") instanceof Map<?, ?> certificate)
                || !(root.get("signature") instanceof String signature)) {
            throw new IllegalArgumentException("not a signed certificate");
        }
        return new SignedCertificate(OwnershipCertificate.fromMap(certificate), signature);
    }
}
