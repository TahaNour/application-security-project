
package tn.supcom.traceit.api.persistence;

import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import jakarta.persistence.TypedQuery;
import jakarta.transaction.Transactional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tn.supcom.traceit.api.persistence.entity.Utilisateur;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JpaAuthAccountStoreTest {

    private static final UUID USER_ID =
            UUID.randomUUID();

    private static final UUID ORG_ID =
            UUID.randomUUID();

    private static final String EMAIL =
            "test@example.test";

    private static final String PASSWORD_HASH =
            "test-password-hash";

    private static final byte[] SECRET =
            new byte[]{10, 20, 30, 40};

    private static final long COUNTER = 100L;

    private JpaAuthAccountStore store;

    private String executedQuery;

    private Map<String, Object> parameters;

    private Utilisateur queryResult;

    private int queryCount;

    private int updatedRows;

    @BeforeEach
    void setUp() throws Exception {

        store = new JpaAuthAccountStore();

        parameters = new HashMap<>();

        executedQuery = null;

        queryCount = 0;

        updatedRows = 1;

        queryResult = createUser();

        store.em = createEntityManager();
    }

    // ==========================================
    // TEST FIXTURE
    // ==========================================

    private Utilisateur createUser() throws Exception {

        var constructor =
                Utilisateur.class.getDeclaredConstructor();

        constructor.setAccessible(true);

        Utilisateur user = constructor.newInstance();

        setField(user, "id", USER_ID);
        setField(user, "organisationId", ORG_ID);
        setField(user, "email", EMAIL);
        setField(user, "passwordHash", PASSWORD_HASH);
        setField(user, "enabled", true);
        setField(user, "mfaRequired", true);
        setField(user, "encryptedTotpSecret", SECRET.clone());
        setField(user, "roles", Set.of("TEST_ROLE"));

        return user;
    }

    private void setField(
            Utilisateur user,
            String name,
            Object value) throws Exception {

        Field field =
                Utilisateur.class.getDeclaredField(name);

        field.setAccessible(true);

        field.set(user, value);
    }

    // ==========================================
    // ENTITY MANAGER PROXY
    // ==========================================

    private EntityManager createEntityManager() {

        return (EntityManager) Proxy.newProxyInstance(

                EntityManager.class.getClassLoader(),

                new Class<?>[]{EntityManager.class},

                (proxy, method, args) -> {

                    return switch (method.getName()) {

                        case "createQuery" -> {

                            queryCount++;

                            executedQuery = (String) args[0];

                            assertEquals(
                                    Utilisateur.class,
                                    args[1]
                            );

                            yield createTypedQuery();
                        }

                        case "find" -> {

                            queryCount++;

                            assertEquals(
                                    Utilisateur.class,
                                    args[0]
                            );

                            assertEquals(USER_ID, args[1]);

                            yield queryResult;
                        }

                        case "createNativeQuery" -> {

                            queryCount++;

                            executedQuery = (String) args[0];

                            yield createNativeQuery();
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
    // JPQL PROXY
    // ==========================================

    @SuppressWarnings("unchecked")
    private TypedQuery<Utilisateur> createTypedQuery() {

        return (TypedQuery<Utilisateur>)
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

                                case "getResultList" ->
                                        queryResult == null
                                                ? List.of()
                                                : List.of(queryResult);

                                default ->
                                        throw new UnsupportedOperationException(
                                                method.getName()
                                        );
                            };
                        }
                );
    }

    // ==========================================
    // NATIVE SQL PROXY
    // ==========================================

    private Query createNativeQuery() {

        return (Query) Proxy.newProxyInstance(

                Query.class.getClassLoader(),

                new Class<?>[]{Query.class},

                (proxy, method, args) -> {

                    return switch (method.getName()) {

                        case "setParameter" -> {

                            parameters.put(
                                    (String) args[0],
                                    args[1]
                            );

                            yield proxy;
                        }

                        case "executeUpdate" -> updatedRows;

                        default ->
                                throw new UnsupportedOperationException(
                                        method.getName()
                                );
                    };
                }
        );
    }

    // ==========================================
    // FIND BY EMAIL
    // ==========================================

    @Test
    void findsExistingAccountByEmail() {

        var result = store.findByEmail(EMAIL);

        assertTrue(result.isPresent());

        var account = result.orElseThrow();

        assertEquals(USER_ID, account.id());
        assertEquals(EMAIL, account.email());
        assertEquals(PASSWORD_HASH, account.passwordHash());
        assertTrue(account.enabled());

        assertEquals(1, queryCount);
    }

    @Test
    void missingEmailReturnsEmpty() {

        queryResult = null;

        assertTrue(
                store.findByEmail(EMAIL).isEmpty()
        );
    }

    @Test
    void nullEmailDoesNotExecuteQuery() {

        assertTrue(
                store.findByEmail(null).isEmpty()
        );

        assertEquals(0, queryCount);
    }

    @Test
    void blankEmailDoesNotExecuteQuery() {

        assertTrue(
                store.findByEmail("   ").isEmpty()
        );

        assertEquals(0, queryCount);
    }

    @Test
    void oversizedEmailDoesNotExecuteQuery() {

        assertTrue(
                store.findByEmail("a".repeat(255))
                        .isEmpty()
        );

        assertEquals(0, queryCount);
    }

    @Test
    void emailQueryUsesBoundParameter() {

        store.findByEmail(EMAIL);

        assertTrue(
                executedQuery.contains("FROM Utilisateur u")
        );

        assertTrue(
                executedQuery.contains("u.email = :email")
        );

        assertTrue(
                executedQuery.contains(
                        "u.passwordHash IS NOT NULL"
                )
        );

        assertFalse(executedQuery.contains(EMAIL));

        assertEquals(
                Map.of("email", EMAIL),
                parameters
        );
    }

    @Test
    void disabledAccountPreservesDisabledStatus()
            throws Exception {

        setField(queryResult, "enabled", false);

        var account =
                store.findByEmail(EMAIL).orElseThrow();

        assertFalse(account.enabled());
    }

    // ==========================================
    // FIND BY ID
    // ==========================================

    @Test
    void findsExistingUserProfile() {

        var profile =
                store.findById(USER_ID).orElseThrow();

        assertEquals(USER_ID, profile.userId());

        assertTrue(profile.enabled());

        assertTrue(profile.mfaRequired());

        assertEquals(
                Set.of("TEST_ROLE"),
                profile.roles()
        );

        assertArrayEquals(
                SECRET,
                profile.encryptedTotpSecret()
        );

        assertEquals(1, queryCount);
    }

    @Test
    void missingUserIdReturnsEmpty() {

        queryResult = null;

        assertTrue(
                store.findById(USER_ID).isEmpty()
        );
    }

    @Test
    void nullUserIdDoesNotExecuteQuery() {

        assertTrue(
                store.findById(null).isEmpty()
        );

        assertEquals(0, queryCount);
    }

    @Test
    void profileSecretIsDefensivelyCopied() {

        var profile =
                store.findById(USER_ID).orElseThrow();

        byte[] returnedSecret =
                profile.encryptedTotpSecret();

        returnedSecret[0] = 99;

        assertArrayEquals(
                SECRET,
                profile.encryptedTotpSecret()
        );
    }

    // ==========================================
    // TOTP COUNTER
    // ==========================================

    @Test
    void acceptsCounterWhenOneRowIsUpdated() {

        updatedRows = 1;

        assertTrue(
                store.acceptTotpCounter(
                        USER_ID,
                        SECRET,
                        COUNTER
                )
        );

        assertEquals(1, queryCount);
    }

    @Test
    void rejectsCounterWhenNoRowIsUpdated() {

        updatedRows = 0;

        assertFalse(
                store.acceptTotpCounter(
                        USER_ID,
                        SECRET,
                        COUNTER
                )
        );
    }

    @Test
    void rejectsUnexpectedMultipleUpdatedRows() {

        updatedRows = 2;

        assertFalse(
                store.acceptTotpCounter(
                        USER_ID,
                        SECRET,
                        COUNTER
                )
        );
    }

    @Test
    void rejectsNegativeCounterWithoutQuery() {

        assertFalse(
                store.acceptTotpCounter(
                        USER_ID,
                        SECRET,
                        -1L
                )
        );

        assertEquals(0, queryCount);
    }

    @Test
    void rejectsNullSecretWithoutQuery() {

        assertFalse(
                store.acceptTotpCounter(
                        USER_ID,
                        null,
                        COUNTER
                )
        );

        assertEquals(0, queryCount);
    }

    @Test
    void rejectsEmptySecretWithoutQuery() {

        assertFalse(
                store.acceptTotpCounter(
                        USER_ID,
                        new byte[0],
                        COUNTER
                )
        );

        assertEquals(0, queryCount);
    }

    @Test
    void rejectsNullUserIdWithoutQuery() {

        assertFalse(
                store.acceptTotpCounter(
                        null,
                        SECRET,
                        COUNTER
                )
        );

        assertEquals(0, queryCount);
    }

    @Test
    void counterUpdateContainsSecurityConditions() {

        store.acceptTotpCounter(
                USER_ID,
                SECRET,
                COUNTER
        );

        assertTrue(
                executedQuery.contains("UPDATE utilisateur")
        );

        assertTrue(
                executedQuery.contains(
                        "SET last_totp_counter = :counter"
                )
        );

        assertTrue(
                executedQuery.contains("WHERE id = :id")
        );

        assertTrue(
                executedQuery.contains("enabled = TRUE")
        );

        assertTrue(
                executedQuery.contains(
                        "encrypted_totp_secret = :secret"
                )
        );

        assertTrue(
                executedQuery.contains(
                        "last_totp_counter IS NULL"
                )
        );

        assertTrue(
                executedQuery.contains(
                        "last_totp_counter < :counter"
                )
        );
    }

    @Test
    void counterUpdateUsesBoundParameters() {

        store.acceptTotpCounter(
                USER_ID,
                SECRET,
                COUNTER
        );

        assertEquals(
                USER_ID,
                parameters.get("id")
        );

        assertEquals(
                COUNTER,
                parameters.get("counter")
        );

        assertArrayEquals(
                SECRET,
                (byte[]) parameters.get("secret")
        );

        assertNotSame(
                SECRET,
                parameters.get("secret")
        );

        assertEquals(3, parameters.size());
    }

    @Test
    void counterUpdateRequiresNewTransaction()
            throws Exception {

        var method =
                JpaAuthAccountStore.class.getMethod(
                        "acceptTotpCounter",
                        UUID.class,
                        byte[].class,
                        long.class
                );

        var transaction =
                method.getAnnotation(Transactional.class);

        assertNotNull(transaction);

        assertEquals(
                Transactional.TxType.REQUIRES_NEW,
                transaction.value()
        );
    }
}
