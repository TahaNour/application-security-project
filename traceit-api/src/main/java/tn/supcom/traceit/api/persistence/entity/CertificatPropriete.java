package tn.supcom.traceit.api.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;

@Entity
@Table(name = "certificat_propriete")
public class CertificatPropriete {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "visuel_id", nullable = false, updatable = false)
    private UUID visualId;

    @Column(name = "organisation_id", nullable = false, updatable = false)
    private UUID organisationId;

    @Column(name = "contenu_signe", nullable = false, updatable = false)
    private byte[] contenuSigne;

    @Column(name = "signature", nullable = false, updatable = false)
    private byte[] signature;

    protected CertificatPropriete() {
        // Constructeur utilisé par Jakarta Persistence.
    }

    /**
     * Le service appelant vérifie la signature et la correspondance
     * entre le contenu signé et le visuel avant l'enregistrement.
     */
    public static CertificatPropriete creer(
            Visuel visuel,
            byte[] contenuSigne,
            byte[] signature) {

        if (visuel == null
                || visuel.getId() == null
                || visuel.getOrganisationId() == null) {
            throw new IllegalArgumentException(
                    "Le visuel doit avoir un identifiant et une organisation."
            );
        }

        if (contenuSigne == null || contenuSigne.length == 0) {
            throw new IllegalArgumentException(
                    "Le contenu signé est obligatoire."
            );
        }

        if (signature == null || signature.length != 64) {
            throw new IllegalArgumentException(
                    "La signature Ed25519 brute doit contenir 64 octets."
            );
        }

        CertificatPropriete certificat = new CertificatPropriete();
        certificat.id = UUID.randomUUID();
        certificat.visualId = visuel.getId();
        certificat.organisationId = visuel.getOrganisationId();
        certificat.contenuSigne = contenuSigne.clone();
        certificat.signature = signature.clone();
        return certificat;
    }

    public UUID getId() {
        return id;
    }

    public UUID getVisualId() {
        return visualId;
    }

    public UUID getOrganisationId() {
        return organisationId;
    }

    public byte[] getContenuSigne() {
        return contenuSigne.clone();
    }

    public byte[] getSignature() {
        return signature.clone();
    }
}
