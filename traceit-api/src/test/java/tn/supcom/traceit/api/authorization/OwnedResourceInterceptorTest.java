package tn.supcom.traceit.api.authorization;

import jakarta.enterprise.inject.Instance;
import jakarta.interceptor.InvocationContext;
import jakarta.ws.rs.NotFoundException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tn.supcom.traceit.api.persistence.entity.Visuel;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class OwnedResourceInterceptorTest {

    private static final UUID USER_ID =
            UUID.randomUUID();

    private static final UUID ORG_A =
            UUID.randomUUID();

    private static final UUID ORG_B =
            UUID.randomUUID();

    private static final UUID RESOURCE_ID =
            UUID.randomUUID();

    private OwnedResourceInterceptor interceptor;

    private AtomicBoolean proceeded;

    private UUID userOrganisation;

    private UUID resourceOrganisation;

    private Set<String> userRoles;

    private boolean authenticated;

    private boolean storeAvailable;

    @BeforeEach
    void setUp() {

        proceeded = new AtomicBoolean(false);

        userOrganisation = ORG_A;
        resourceOrganisation = ORG_A;

        userRoles = Set.of("USER");

        authenticated = true;
        storeAvailable = true;

        interceptor =
                new OwnedResourceInterceptor();

        interceptor.accessPolicy =
                new AccessPolicy();

        interceptor.userContext =
                new AuthenticatedUserContext() {

            @Override
            public UUID requireUserId() {

                if (!authenticated) {
                    throw new NotFoundException();
                }

                return USER_ID;
            }

            @Override
            public Set<String> getMatchingRoles(
                    Set<String> allowedRoles) {

                requireUserId();

                return userRoles.stream()
                        .filter(allowedRoles::contains)
                        .collect(
                            java.util.stream.Collectors
                                .toUnmodifiableSet()
                        );
            }
        };

        OwnershipStore store =
                new OwnershipStore() {

            @Override
            public Optional<UUID> findUserOrganisation(
                    UUID userId) {

                return Optional.ofNullable(
                        userOrganisation
                );
            }

            @Override
            public Optional<UUID> findResourceOrganisation(
                    Class<?> entity,
                    UUID resourceId,
                    UUID principalOrganisationId) {

                if (resourceOrganisation == null
                        || !resourceOrganisation.equals(
                                principalOrganisationId)) {

                    return Optional.empty();
                }

                return Optional.of(
                        resourceOrganisation
                );
            }
        };

        interceptor.ownershipStores =
                createStoreInstance(store);
    }

    @SuppressWarnings("unchecked")
    private Instance<OwnershipStore> createStoreInstance(
            OwnershipStore store) {

        return (Instance<OwnershipStore>)
                Proxy.newProxyInstance(
                    Instance.class.getClassLoader(),

                    new Class<?>[]{Instance.class},

                    (proxy, method, args) -> {

                        return switch (method.getName()) {

                            case "isResolvable" ->
                                    storeAvailable;

                            case "get" -> store;

                            default ->
                                throw new UnsupportedOperationException(
                                    method.getName()
                                );
                        };
                    }
                );
    }

    static class ProtectedService {

        @OwnedResource(
                entity = Visuel.class,
                idParameter = 0,
                roles = {"USER"}
        )
        public String findVisuel(UUID id) {

            return "ACCESS_GRANTED";
        }
    }

    private InvocationContext invocation(
            Object resourceId)
            throws Exception {

        Method method =
                ProtectedService.class.getMethod(
                        "findVisuel",
                        UUID.class
                );

        return (InvocationContext)
                Proxy.newProxyInstance(

                    InvocationContext.class
                            .getClassLoader(),

                    new Class<?>[]{
                            InvocationContext.class
                    },

                    (proxy, calledMethod, args) -> {

                        return switch (
                                calledMethod.getName()) {

                            case "getMethod" ->
                                    method;

                            case "getParameters" ->
                                    new Object[]{resourceId};

                            case "proceed" -> {

                                proceeded.set(true);

                                yield "ACCESS_GRANTED";
                            }

                            default ->
                                throw new UnsupportedOperationException(
                                    calledMethod.getName()
                                );
                        };
                    }
                );
    }

    @Test
    void sameOrganisationAndAllowedRoleAreAccepted()
            throws Exception {

        Object result =
                interceptor.authorize(
                        invocation(RESOURCE_ID)
                );

        assertEquals(
                "ACCESS_GRANTED",
                result
        );

        assertTrue(proceeded.get());
    }

    @Test
    void differentOrganisationIsRejected()
            throws Exception {

        resourceOrganisation = ORG_B;

        assertDenied(RESOURCE_ID);
    }

    @Test
    void unauthorizedRoleIsRejected()
            throws Exception {

        userRoles = Set.of("OTHER_ROLE");

        assertDenied(RESOURCE_ID);
    }

    @Test
    void missingResourceIsRejected()
            throws Exception {

        resourceOrganisation = null;

        assertDenied(RESOURCE_ID);
    }

    @Test
    void unauthenticatedUserIsRejected()
            throws Exception {

        authenticated = false;

        assertDenied(RESOURCE_ID);
    }

    @Test
    void invalidResourceIdentifierIsRejected()
            throws Exception {

        assertDenied("invalid-uuid");
    }

    @Test
    void unavailableOwnershipStoreIsRejected()
            throws Exception {

        storeAvailable = false;

        assertDenied(RESOURCE_ID);
    }

    private void assertDenied(Object resourceId)
            throws Exception {

        InvocationContext context =
                invocation(resourceId);

        NotFoundException exception =
                assertThrows(
                    NotFoundException.class,
                    () -> interceptor.authorize(context)
                );

        assertEquals(
                404,
                exception.getResponse().getStatus()
        );

        assertFalse(
                proceeded.get(),
                "Protected method must not be executed"
        );
    }
}
