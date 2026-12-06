package tn.supcom.traceit.api.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;

@Entity
@Table(name = "organisation")
public class Organisation {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    protected Organisation() {
        // Constructeur utilisé par Jakarta Persistence.
    }

    public static Organisation creer() {
        Organisation organisation = new Organisation();
        organisation.id = UUID.randomUUID();
        return organisation;
    }

    public UUID getId() {
        return id;
    }
}
