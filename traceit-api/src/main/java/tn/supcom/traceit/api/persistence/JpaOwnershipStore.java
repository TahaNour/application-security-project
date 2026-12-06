package tn.supcom.traceit.api.persistence;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;

import tn.supcom.traceit.api.authorization.OwnershipStore;
import tn.supcom.traceit.api.persistence.entity.Utilisateur;
import tn.supcom.traceit.api.persistence.entity.Visuel;
import tn.supcom.traceit.api.persistence.entity.CertificatPropriete;

import java.util.Optional;
import java.util.UUID;

@ApplicationScoped
public class JpaOwnershipStore implements OwnershipStore {

    @PersistenceContext
    EntityManager em;

    @Override
    public Optional<UUID> findUserOrganisation(
            UUID userId) {

        if (userId == null) {
            return Optional.empty();
        }

        return em.createQuery(
                """
                SELECT u.organisationId
                FROM Utilisateur u
                WHERE u.id = :id
                """,
                UUID.class
        )
        .setParameter("id", userId)
        .getResultStream()
        .findFirst();
    }

    @Override
    public Optional<UUID> findResourceOrganisation(
            Class<?> entity,
            UUID resourceId,
            UUID principalOrganisationId) {

        if (entity == null
                || resourceId == null
                || principalOrganisationId == null) {

            return Optional.empty();
        }

        if (entity == Visuel.class) {

            return em.createQuery(
                    """
                    SELECT v.organisationId
                    FROM Visuel v
                    WHERE v.id = :id
                    AND v.organisationId = :org
                    """,
                    UUID.class
            )
            .setParameter("id", resourceId)
            .setParameter("org", principalOrganisationId)
            .getResultStream()
            .findFirst();
        }

        if (entity == CertificatPropriete.class) {

            return em.createQuery(
                    """
                    SELECT c.organisationId
                    FROM CertificatPropriete c
                    WHERE c.id = :id
                    AND c.organisationId = :org
                    """,
                    UUID.class
            )
            .setParameter("id", resourceId)
            .setParameter("org", principalOrganisationId)
            .getResultStream()
            .findFirst();
        }

        if (entity == Utilisateur.class) {

            return em.createQuery(
                    """
                    SELECT u.organisationId
                    FROM Utilisateur u
                    WHERE u.id = :id
                    AND u.organisationId = :org
                    """,
                    UUID.class
            )
            .setParameter("id", resourceId)
            .setParameter("org", principalOrganisationId)
            .getResultStream()
            .findFirst();
        }

        return Optional.empty();
    }
}
