package tn.supcom.traceit.api.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;

@Entity
@Table(name = "utilisateur")
public class Utilisateur {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "organisation_id", nullable = false, updatable = false)
    private UUID organisationId;

    protected Utilisateur() {
        // Constructeur utilisé par Jakarta Persistence.
    }

    public static Utilisateur creer(Organisation organisation) {
        if (organisation == null) {
            throw new IllegalArgumentException(
                    "Une organisation est obligatoire."
            );
        }

        UUID organisationId = organisation.getId();

        if (organisationId == null) {
            throw new IllegalArgumentException(
                    "L'organisation doit posséder un identifiant."
            );
        }

        Utilisateur utilisateur = new Utilisateur();
        utilisateur.id = UUID.randomUUID();
        utilisateur.organisationId = organisationId;
        return utilisateur;
    }

    public UUID getId() {
        return id;
    }

    public UUID getOrganisationId() {
        return organisationId;
    }
}
