
package tn.supcom.traceit.api.persistence;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tn.supcom.traceit.api.persistence.entity.Organisation;
import tn.supcom.traceit.api.persistence.entity.Utilisateur;
import tn.supcom.traceit.api.persistence.entity.Visuel;
import tn.supcom.traceit.api.persistence.entity.CertificatPropriete;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class JpaOwnershipStoreTest {

    private static final UUID USER_ID =
            UUID.randomUUID();

    private static final UUID RESOURCE_ID =
            UUID.randomUUID();

    private static final UUID ORG_A =
            UUID.randomUUID();

    private JpaOwnershipStore store;

    private String executedQuery;

    private Map<String, Object> parameters;

    private UUID queryResult;

    private int queryCount;

    @BeforeEach
    void setUp() {

        store = new JpaOwnershipStore();

        parameters = new HashMap<>();

        executedQuery = null;

        queryResult = ORG_A;

        queryCount = 0;

        store.em = createEntityManager();
    }

    private EntityManager createEntityManager() {

        return (EntityManager)
                Proxy.newProxyInstance(

                    EntityManager.class.getClassLoader(),

                    new Class<?>[]{EntityManager.class},

                    (proxy, method, args) -> {

                        if ("createQuery".equals(
                                method.getName())) {

                            queryCount++;

                            executedQuery = (String) args[0];

                            assertEquals(
                                    UUID.class,
                                    args[1]
                            );

                            return createTypedQuery();
                        }

                        throw new UnsupportedOperationException(
                                method.getName()
                        );
                    }
                );
    }

    @SuppressWarnings("unchecked")
    private TypedQuery<UUID> createTypedQuery() {

        return (TypedQuery<UUID>)
                Proxy.newProxyInstance(

                    TypedQuery.class.getClassLoader(),

                    new Class<?>[]{TypedQuery.class},

                    (proxy, method, args) -> {

                        return switch (method.getName()) {

                            case "setParameter" -> {

                                parameters.put(
                                        (String) args[0],
                                        args[1]
                                );

                                yield proxy;
                            }

                            case "getResultStream" ->
                                    queryResult == null
                                        ? Stream.empty()
                                        : Stream.of(queryResult);

                            default ->
                                throw new UnsupportedOperationException(
                                        method.getName()
                                );
                        };
                    }
                );
    }

    @Test
    void findsUserOrganisation() {

        Optional<UUID> result =
                store.findUserOrganisation(USER_ID);

        assertEquals(
                Optional.of(ORG_A),
                result
        );

        assertTrue(
                executedQuery.contains("FROM Utilisateur u")
        );

        assertTrue(
                executedQuery.contains("u.id = :id")
        );

        assertEquals(
                Map.of("id", USER_ID),
                parameters
        );

        assertEquals(1, queryCount);
    }

    @Test
    void missingUserReturnsEmpty() {

        queryResult = null;

        assertTrue(
                store.findUserOrganisation(USER_ID)
                        .isEmpty()
        );
    }

    @Test
    void nullUserIdDoesNotExecuteQuery() {

        assertTrue(
                store.findUserOrganisation(null)
                        .isEmpty()
        );

        assertEquals(0, queryCount);
    }

    @Test
    void visualQueryFiltersByOrganisation() {

        Optional<UUID> result =
                store.findResourceOrganisation(
                        Visuel.class,
                        RESOURCE_ID,
                        ORG_A
                );

        assertEquals(
                Optional.of(ORG_A),
                result
        );

        assertTrue(
                executedQuery.contains("FROM Visuel v")
        );

        assertOrganisationFilter("v");
    }

    @Test
    void certificateQueryFiltersByOrganisation() {

        Optional<UUID> result =
                store.findResourceOrganisation(
                        CertificatPropriete.class,
                        RESOURCE_ID,
                        ORG_A
                );

        assertEquals(
                Optional.of(ORG_A),
                result
        );

        assertTrue(
                executedQuery.contains(
                        "FROM CertificatPropriete c"
                )
        );

        assertOrganisationFilter("c");
    }

    @Test
    void userQueryFiltersByOrganisation() {

        Optional<UUID> result =
                store.findResourceOrganisation(
                        Utilisateur.class,
                        RESOURCE_ID,
                        ORG_A
                );

        assertEquals(
                Optional.of(ORG_A),
                result
        );

        assertTrue(
                executedQuery.contains(
                        "FROM Utilisateur u"
                )
        );

        assertOrganisationFilter("u");
    }

    @Test
    void inaccessibleResourceReturnsEmpty() {

        queryResult = null;

        Optional<UUID> result =
                store.findResourceOrganisation(
                        Visuel.class,
                        RESOURCE_ID,
                        ORG_A
                );

        assertTrue(result.isEmpty());

        assertOrganisationFilter("v");
    }

    @Test
    void unsupportedEntityDoesNotExecuteQuery() {

        Optional<UUID> result =
                store.findResourceOrganisation(
                        Organisation.class,
                        RESOURCE_ID,
                        ORG_A
                );

        assertTrue(result.isEmpty());

        assertEquals(0, queryCount);
    }

    @Test
    void nullEntityDoesNotExecuteQuery() {

        assertTrue(
                store.findResourceOrganisation(
                        null,
                        RESOURCE_ID,
                        ORG_A
                ).isEmpty()
        );

        assertEquals(0, queryCount);
    }

    @Test
    void nullResourceIdDoesNotExecuteQuery() {

        assertTrue(
                store.findResourceOrganisation(
                        Visuel.class,
                        null,
                        ORG_A
                ).isEmpty()
        );

        assertEquals(0, queryCount);
    }

    @Test
    void nullOrganisationDoesNotExecuteQuery() {

        assertTrue(
                store.findResourceOrganisation(
                        Visuel.class,
                        RESOURCE_ID,
                        null
                ).isEmpty()
        );

        assertEquals(0, queryCount);
    }

    private void assertOrganisationFilter(
            String alias) {

        assertTrue(
                executedQuery.contains(
                        alias + ".id = :id"
                )
        );

        assertTrue(
                executedQuery.contains(
                        alias + ".organisationId = :org"
                )
        );

        assertEquals(
                Map.of(
                        "id", RESOURCE_ID,
                        "org", ORG_A
                ),
                parameters
        );

        assertEquals(1, queryCount);
    }
}
