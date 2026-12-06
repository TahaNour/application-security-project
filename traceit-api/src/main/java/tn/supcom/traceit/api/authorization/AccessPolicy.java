package tn.supcom.traceit.api.authorization;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.NotFoundException;

import java.util.UUID;
import java.util.Set;
import java.util.Collections;

@ApplicationScoped
public class AccessPolicy {

    public boolean isAllowed(
            UUID principalOrganisationId,
            UUID resourceOrganisationId,
            Set<String> principalRoles,
            Set<String> allowedRoles) {

        if (principalOrganisationId == null
                || resourceOrganisationId == null
                || principalRoles == null
                || allowedRoles == null
                || principalRoles.isEmpty()
                || allowedRoles.isEmpty()) {

            return false;
        }

        if (!principalOrganisationId.equals(
                resourceOrganisationId)) {

            return false;
        }

        return !Collections.disjoint(
                principalRoles,
                allowedRoles
        );
    }

    public void requireAccess(
            UUID principalOrganisationId,
            UUID resourceOrganisationId,
            Set<String> principalRoles,
            Set<String> allowedRoles) {

        if (!isAllowed(
                principalOrganisationId,
                resourceOrganisationId,
                principalRoles,
                allowedRoles)) {

            throw new NotFoundException();
        }
    }
}
