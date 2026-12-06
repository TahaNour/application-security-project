package tn.supcom.traceit.api.authorization;

import java.util.Optional;
import java.util.UUID;

public interface OwnershipStore {

    Optional<UUID> findUserOrganisation(
            UUID userId
    );

    Optional<UUID> findResourceOrganisation(
            Class<?> entity,
            UUID resourceId,
            UUID principalOrganisationId
    );
}

