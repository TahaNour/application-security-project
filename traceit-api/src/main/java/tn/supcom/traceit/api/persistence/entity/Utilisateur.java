package tn.supcom.traceit.api.persistence.entity;

import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Table;

import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "utilisateur")
public class Utilisateur {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "organisation_id", nullable = false, updatable = false)
    private UUID organisationId;

    @Column(name = "email", length = 254, unique = true)
    private String email;

    @Column(name = "password_hash", columnDefinition = "text")
    private String passwordHash;

    @Column(name = "enabled", nullable = false)
    private boolean enabled = false;

    @Column(name = "mfa_required", nullable = false)
    private boolean mfaRequired = true;

    @Column(name = "encrypted_totp_secret", columnDefinition = "bytea")
    private byte[] encryptedTotpSecret;

    @Column(name = "last_totp_counter")
    private Long lastTotpCounter;

    @ElementCollection(fetch = FetchType.LAZY)
    @CollectionTable(
        name = "utilisateur_role",
        joinColumns = @JoinColumn(name = "utilisateur_id")
    )
    @Column(name = "role", nullable = false, length = 64)
    private Set<String> roles = new HashSet<>();

    protected Utilisateur() {
        // Constructeur JPA.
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
                "L'organisation doit posseder un identifiant."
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

    public String getEmail() {
        return email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public boolean isMfaRequired() {
        return mfaRequired;
    }

    public byte[] getEncryptedTotpSecret() {
        return encryptedTotpSecret == null
            ? null
            : encryptedTotpSecret.clone();
    }

    public Long getLastTotpCounter() {
        return lastTotpCounter;
    }

    public Set<String> getRoles() {
        return Set.copyOf(roles);
    }

    @Override
    public String toString() {
        return "Utilisateur[REDACTED]";
    }
}