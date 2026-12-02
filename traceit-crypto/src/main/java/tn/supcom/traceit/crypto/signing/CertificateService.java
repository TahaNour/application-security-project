package tn.supcom.traceit.crypto.signing;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;

/**
 * Issues and checks ownership certificates (C-S2.2, SEC-NREP-01).
 * Step 5 of the vertical flow: B calls {@link #issue} after the watermark is embedded,
 * with the SHA-256 of the stored image.
 */
@ApplicationScoped
public class CertificateService {

    private Ed25519SigningService signer;
    private Clock clock;

    /** For the CDI proxy only. */
    protected CertificateService() {
    }

    @Inject
    public CertificateService(Ed25519SigningService signer) {
        this(signer, Clock.systemUTC());
    }

    CertificateService(Ed25519SigningService signer, Clock clock) {
        this.signer = signer;
        this.clock = clock;
    }

    public SignedCertificate issue(UUID visualId, String sha256Hex, UUID organisationId) {
        OwnershipCertificate certificate = new OwnershipCertificate(
                visualId.toString(),
                sha256Hex.toLowerCase(Locale.ROOT),
                organisationId.toString(),
                clock.instant().truncatedTo(ChronoUnit.SECONDS).toString(),
                signer.currentKid());
        byte[] signature = signer.sign(certificate.canonicalBytes());
        return new SignedCertificate(certificate, Base64.getUrlEncoder().withoutPadding().encodeToString(signature));
    }

    /** True only for an untouched certificate signed by a trusted key. */
    public boolean verify(SignedCertificate signed) {
        try {
            byte[] signature = Base64.getUrlDecoder().decode(signed.signature());
            return signer.verify(signed.certificate().canonicalBytes(), signature, signed.certificate().kid());
        } catch (IllegalArgumentException e) {
            return false; // bad base64
        }
    }
}
