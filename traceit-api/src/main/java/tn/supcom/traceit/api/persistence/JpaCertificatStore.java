package tn.supcom.traceit.api.persistence;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.NotFoundException;

import tn.supcom.traceit.api.authorization.AuthenticatedUserContext;
import tn.supcom.traceit.api.authorization.OwnershipStore;
import tn.supcom.traceit.api.persistence.entity.CertificatPropriete;

import java.util.UUID;

@ApplicationScoped
public class JpaCertificatStore {

    @PersistenceContext(unitName = "traceitPU")
    EntityManager em;

    @Inject
    AuthenticatedUserContext userContext;

    @Inject
    OwnershipStore ownershipStore;

    @Transactional(Transactional.TxType.REQUIRED)
    public CertificatPropriete findById(UUID id) {

        if (id == null) {
            throw new NotFoundException();
        }

        UUID userId =
                userContext.requireUserId();

        UUID principalOrg =
                ownershipStore
                        .findUserOrganisation(userId)
                        .orElseThrow(
                                NotFoundException::new
                        );

        return em.createQuery(
                """
                SELECT c
                FROM CertificatPropriete c
                WHERE c.id = :id
                AND c.organisationId = :org
                """,
                CertificatPropriete.class
        )
        .setParameter("id", id)
        .setParameter("org", principalOrg)
        .getResultList()
        .stream()
        .findFirst()
        .orElseThrow(NotFoundException::new);
    }
}
