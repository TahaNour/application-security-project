package tn.supcom.traceit.api.service;

import jakarta.ws.rs.NotFoundException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tn.supcom.traceit.api.authorization.OwnedResource;
import tn.supcom.traceit.api.authorization.Roles;
import tn.supcom.traceit.api.persistence.JpaVisuelStore;
import tn.supcom.traceit.api.persistence.entity.Visuel;
import tn.supcom.traceit.api.persistence.entity.Organisation;
import tn.supcom.traceit.api.persistence.entity.Utilisateur;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class VisuelServiceTest {

    private static final UUID VISUEL_ID =
            UUID.randomUUID();

    private VisuelService service;

    private UUID receivedId;

    private Visuel expectedVisuel;

    private boolean rejectAccess;

    private int storeCalls;

    @BeforeEach
    void setUp() {

        service = new VisuelService();

        receivedId = null;

        rejectAccess = false;

        storeCalls = 0;

        expectedVisuel = null;

        service.visuelStore = new JpaVisuelStore() {

            @Override
            public Visuel findById(UUID id) {

                storeCalls++;

                receivedId = id;

                if (rejectAccess) {
                    throw new NotFoundException();
                }

                return expectedVisuel;
            }
        };
    }

    private OwnedResource getAnnotation()
            throws Exception {

        var method =
                VisuelService.class.getMethod(
                        "findForVerification",
                        UUID.class
                );

        return method.getAnnotation(
                OwnedResource.class
        );
    }

    @Test
    void verificationHasOwnedResourceAnnotation()
            throws Exception {

        assertNotNull(getAnnotation());
    }

    @Test
    void verificationProtectsVisuelEntity()
            throws Exception {

        assertEquals(
                Visuel.class,
                getAnnotation().entity()
        );
    }

    @Test
    void verificationUsesFirstParameterAsId()
            throws Exception {

        assertEquals(
                0,
                getAnnotation().idParameter()
        );
    }

    @Test
    void verificationAllowsOnlyInvestigator()
            throws Exception {

        assertArrayEquals(
                new String[]{Roles.ENQUETEUR},
                getAnnotation().roles()
        );
    }

    @Test
    void verificationDelegatesToPersistence()
            throws Exception {

        var constructor =
                Visuel.class.getDeclaredConstructor();

        constructor.setAccessible(true);

        expectedVisuel = constructor.newInstance();

        Visuel result =
                service.findForVerification(VISUEL_ID);

        assertSame(expectedVisuel, result);

        assertEquals(VISUEL_ID, receivedId);

        assertEquals(1, storeCalls);
    }

    @Test
    void verificationPropagatesNotFoundException() {

        rejectAccess = true;

        assertThrows(
                NotFoundException.class,
                () -> service.findForVerification(VISUEL_ID)
        );

        assertEquals(1, storeCalls);
    }
}
