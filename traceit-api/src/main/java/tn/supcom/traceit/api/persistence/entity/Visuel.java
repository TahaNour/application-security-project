package tn.supcom.traceit.api.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;

@Entity
@Table(name = "visuel")
public class Visuel {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "organisation_id", nullable = false, updatable = false)
    private UUID organisationId;

    protected Visuel() {
        // Constructeur utilisé par Jakarta Persistence.
    }

    public static Visuel creer(Utilisateur utilisateur) {
        if (utilisateur == null) {
            throw new IllegalArgumentException(
                    "Un utilisateur est obligatoire."
            );
        }

        UUID organisationId = utilisateur.getOrganisationId();

        if (organisationId == null) {
            throw new IllegalArgumentException(
                    "L'utilisateur doit appartenir à une organisation."
            );
        }

        Visuel visuel = new Visuel();
        visuel.id = UUID.randomUUID();
        visuel.organisationId = organisationId;
        return visuel;
    }

    public UUID getId() {
        return id;
    }

    public UUID getOrganisationId() {
        return organisationId;
    }
}
