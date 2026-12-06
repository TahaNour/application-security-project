package tn.supcom.traceit.api.authorization;

import jakarta.ws.rs.NotFoundException;

import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AccessPolicyTest {

    private final AccessPolicy policy =
            new AccessPolicy();

    private final UUID organisationA =
            UUID.randomUUID();

    private final UUID organisationB =
            UUID.randomUUID();

    private final Set<String> allowedRoles =
            Set.of("TEST_ROLE");

    @Test
    void sameOrganisationAndAllowedRole() {

        assertTrue(policy.isAllowed(
                organisationA,
                organisationA,
                Set.of("TEST_ROLE"),
                allowedRoles
        ));
    }

    @Test
    void differentOrganisationIsDenied() {

        assertFalse(policy.isAllowed(
                organisationA,
                organisationB,
                Set.of("TEST_ROLE"),
                allowedRoles
        ));
    }

    @Test
    void unauthorizedRoleIsDenied() {

        assertFalse(policy.isAllowed(
                organisationA,
                organisationA,
                Set.of("OTHER_ROLE"),
                allowedRoles
        ));
    }

    @Test
    void missingOrganisationIsDenied() {

        assertFalse(policy.isAllowed(
                null,
                organisationA,
                Set.of("TEST_ROLE"),
                allowedRoles
        ));
    }

    @Test
    void missingRolesAreDenied() {

        assertFalse(policy.isAllowed(
                organisationA,
                organisationA,
                Set.of(),
                allowedRoles
        ));
    }

    @Test
    void deniedAccessReturns404() {

        NotFoundException exception =
                assertThrows(
                        NotFoundException.class,
                        () -> policy.requireAccess(
                                organisationA,
                                organisationB,
                                Set.of("TEST_ROLE"),
                                allowedRoles
                        )
                );

        assertEquals(
                404,
                exception.getResponse().getStatus()
        );
    }

    @Test
    void authorizedAccessDoesNotThrow() {

        assertDoesNotThrow(
                () -> policy.requireAccess(
                        organisationA,
                        organisationA,
                        Set.of("TEST_ROLE"),
                        allowedRoles
                )
        );
    }
}
