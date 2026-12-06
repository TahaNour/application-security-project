package tn.supcom.traceit.api.persistence;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.ws.rs.NotFoundException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tn.supcom.traceit.api.authorization.AuthenticatedUserContext;
import tn.supcom.traceit.api.authorization.OwnershipStore;
import tn.supcom.traceit.api.persistence.entity.CertificatPropriete;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JpaCertificatStoreTest {

    private static final UUID USER_ID = UUID.randomUUID();

    private static final UUID ORG_A = UUID.randomUUID();

    private static final UUID ORG_B = UUID.randomUUID();

    private static final UUID CERTIFICAT_ID = UUID.randomUUID();

    private JpaCertificatStore store;

    private UUID principalOrg;

    private UUID principalId;

    private CertificatPropriete certificat;

    private String executedQuery;

    private Map<String, Object> parameters;

    private int queryCount;

    @BeforeEach
    void setUp() throws Exception {

        store = new JpaCertificatStore();

        principalOrg = ORG_A;

        principalId = USER_ID;

        parameters = new HashMap<>();

        queryCount = 0;

        certificat = createCertificat(
                CERTIFICAT_ID,
                ORG_A
        );

        store.userContext = new AuthenticatedUserContext() {

            @Override
            public UUID requireUserId() {

                if (principalId == null) {
                    throw new NotFoundException();
                }

                return principalId;
            }
        };

        store.ownershipStore = new OwnershipStore() {

            @Override
            public Optional<UUID> findUserOrganisation(
                    UUID userId) {

                assertEquals(USER_ID, userId);

                return Optional.ofNullable(principalOrg);
            }

            @Override
            public Optional<UUID> findResourceOrganisation(
                    Class<?> entity,
                    UUID resourceId,
                    UUID organisationId) {

                throw new UnsupportedOperationException();
            }
        };

        store.em = createEntityManager();
    }

    // ==========================================
    // TEST FIXTURE
    // ==========================================

    private CertificatPropriete createCertificat(
            UUID id,
            UUID organisationId) throws Exception {

        var constructor =
                CertificatPropriete.class
                        .getDeclaredConstructor();

        constructor.setAccessible(true);

        CertificatPropriete result =
                constructor.newInstance();

        Field idField =
                CertificatPropriete.class
                        .getDeclaredField("id");

        idField.setAccessible(true);

        idField.set(result, id);

        Field orgField =
                CertificatPropriete.class
                        .getDeclaredField("organisationId");

        orgField.setAccessible(true);

        orgField.set(result, organisationId);

        return result;
    }

    // ==========================================
    // ENTITY MANAGER PROXY
    // ==========================================

    private EntityManager createEntityManager() {

        return (EntityManager) Proxy.newProxyInstance(

                EntityManager.class.getClassLoader(),

                new Class<?>[]{EntityManager.class},

                (proxy, method, args) -> {

                    if ("createQuery".equals(
                            method.getName())) {

                        queryCount++;

                        executedQuery = (String) args[0];

                        assertEquals(
                                CertificatPropriete.class,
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

    // ==========================================
    // JPQL PROXY
    // ==========================================

    @SuppressWarnings("unchecked")
    private TypedQuery<CertificatPropriete>
            createTypedQuery() {

        return (TypedQuery<CertificatPropriete>)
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

                                case "getResultList" -> {

                                    if (certificat != null
                                            && certificat.getId()
                                                    .equals(
                                                        parameters.get("id")
                                                    )
                                            && certificat.getOrganisationId()
                                                    .equals(
                                                        parameters.get("org")
                                                    )) {

                                        yield List.of(certificat);
                                    }

                                    yield List.of();
                                }

                                default ->
                                        throw new UnsupportedOperationException(
                                                method.getName()
                                        );
                            };
                        }
                );
    }

    // ==========================================
    // AUTHORIZED ACCESS
    // ==========================================

    @Test
    void findsCertificateFromSameOrganisation() {

        CertificatPropriete result =
                store.findById(CERTIFICAT_ID);

        assertEquals(
                CERTIFICAT_ID,
                result.getId()
        );

        assertEquals(
                ORG_A,
                result.getOrganisationId()
        );

        assertEquals(1, queryCount);
    }

    // ==========================================
    // CROSS-ORGANISATION ACCESS
    // ==========================================

    @Test
    void rejectsCertificateFromAnotherOrganisation()
            throws Exception {

        certificat = createCertificat(
                CERTIFICAT_ID,
                ORG_B
        );

        assertThrows(
                NotFoundException.class,
                () -> store.findById(CERTIFICAT_ID)
        );

        assertEquals(
                ORG_A,
                parameters.get("org")
        );
    }

    @Test
    void rejectsUnknownCertificate() {

        assertThrows(
                NotFoundException.class,
                () -> store.findById(UUID.randomUUID())
        );
    }

    @Test
    void rejectsMissingCertificate() {

        certificat = null;

        assertThrows(
                NotFoundException.class,
                () -> store.findById(CERTIFICAT_ID)
        );
    }

    // ==========================================
    // INPUT AND AUTHENTICATION VALIDATION
    // ==========================================

    @Test
    void rejectsNullIdWithoutQuery() {

        assertThrows(
                NotFoundException.class,
                () -> store.findById(null)
        );

        assertEquals(0, queryCount);
    }

    @Test
    void rejectsUnauthenticatedUserWithoutQuery() {

        principalId = null;

        assertThrows(
                NotFoundException.class,
                () -> store.findById(CERTIFICAT_ID)
        );

        assertEquals(0, queryCount);
    }

    @Test
    void rejectsUserWithoutOrganisation() {

        principalOrg = null;

        assertThrows(
                NotFoundException.class,
                () -> store.findById(CERTIFICAT_ID)
        );

        assertEquals(0, queryCount);
    }

    // ==========================================
    // QUERY SECURITY
    // ==========================================

    @Test
    void queryFiltersByIdAndOrganisation() {

        store.findById(CERTIFICAT_ID);

        assertTrue(
                executedQuery.contains(
                        "FROM CertificatPropriete c"
                )
        );

        assertTrue(
                executedQuery.contains(
                        "c.id = :id"
                )
        );

        assertTrue(
                executedQuery.contains(
                        "AND c.organisationId = :org"
                )
        );
    }

    @Test
    void queryUsesBoundParameters() {

        store.findById(CERTIFICAT_ID);

        assertEquals(
                Map.of(
                        "id", CERTIFICAT_ID,
                        "org", ORG_A
                ),
                parameters
        );

        assertFalse(
                executedQuery.contains(
                        CERTIFICAT_ID.toString()
                )
        );

        assertFalse(
                executedQuery.contains(
                        ORG_A.toString()
                )
        );
    }

    @Test
    void organisationComesFromAuthenticatedUser()
            throws Exception {

        principalOrg = ORG_B;

        certificat = createCertificat(
                CERTIFICAT_ID,
                ORG_B
        );

        CertificatPropriete result =
                store.findById(CERTIFICAT_ID);

        assertEquals(
                ORG_B,
                parameters.get("org")
        );

        assertEquals(
                ORG_B,
                result.getOrganisationId()
        );
    }
}
