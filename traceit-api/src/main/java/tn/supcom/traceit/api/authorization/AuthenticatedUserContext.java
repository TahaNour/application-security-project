package tn.supcom.traceit.api.authorization;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.SecurityContext;
import jakarta.ws.rs.NotFoundException;

import java.security.Principal;
import java.util.UUID;
import java.util.Set;
import java.util.HashSet;

@RequestScoped
public class AuthenticatedUserContext {

    @Inject
    SecurityContext securityContext;

    public UUID requireUserId() {

        Principal principal =
                securityContext.getCallerPrincipal();

        if (principal == null) {
            throw new NotFoundException();
        }

        try {

            return UUID.fromString(
                    principal.getName()
            );

        } catch (IllegalArgumentException e) {

            throw new NotFoundException();
        }
    }

    public Set<String> getMatchingRoles(
            Set<String> allowedRoles) {

        requireUserId();

        if (allowedRoles == null
                || allowedRoles.isEmpty()) {

            return Set.of();
        }

        Set<String> matchingRoles =
                new HashSet<>();

        for (String role : allowedRoles) {

            if (role != null
                    && securityContext.isCallerInRole(role)) {

                matchingRoles.add(role);
            }
        }

        return Set.copyOf(matchingRoles);
    }
}

