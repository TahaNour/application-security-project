package tn.supcom.traceit.api.authorization;

import jakarta.annotation.Priority;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.interceptor.AroundInvoke;
import jakarta.interceptor.Interceptor;
import jakarta.interceptor.InvocationContext;
import jakarta.ws.rs.NotFoundException;

import java.util.Arrays;
import java.util.Set;
import java.util.HashSet;
import java.util.UUID;

@OwnedResource
@Interceptor
@Priority(Interceptor.Priority.APPLICATION)
public class OwnedResourceInterceptor {

    @Inject
    AuthenticatedUserContext userContext;

    @Inject
    AccessPolicy accessPolicy;

    @Inject
    Instance<OwnershipStore> ownershipStores;

    @AroundInvoke
    public Object authorize(
            InvocationContext context)
            throws Exception {

        OwnedResource annotation =
                context.getMethod()
                        .getAnnotation(
                                OwnedResource.class
                        );

        if (annotation == null
                || annotation.entity() == Void.class
                || annotation.roles().length == 0) {

            throw new NotFoundException();
        }

        Object[] parameters =
                context.getParameters();

        int index =
                annotation.idParameter();

        if (index < 0
                || index >= parameters.length
                || !(parameters[index]
                        instanceof UUID resourceId)) {

            throw new NotFoundException();
        }

        UUID userId =
                userContext.requireUserId();

        Set<String> allowedRoles =
                new HashSet<>(
                        Arrays.asList(
                                annotation.roles()
                        )
                );

        Set<String> principalRoles =
                userContext.getMatchingRoles(
                        allowedRoles
                );

        if (principalRoles.isEmpty()) {

            throw new NotFoundException();
        }

        if (!ownershipStores.isResolvable()) {

            throw new NotFoundException();
        }

        OwnershipStore ownershipStore =
                ownershipStores.get();

        UUID principalOrganisationId =
                ownershipStore
                        .findUserOrganisation(userId)
                        .orElseThrow(
                                NotFoundException::new
                        );

        UUID resourceOrganisationId =
                ownershipStore
                        .findResourceOrganisation(
                                annotation.entity(),
                                resourceId,
                                principalOrganisationId
                        )
                        .orElseThrow(
                                NotFoundException::new
                        );

        accessPolicy.requireAccess(
                principalOrganisationId,
                resourceOrganisationId,
                principalRoles,
                allowedRoles
        );

        return context.proceed();
    }
}
