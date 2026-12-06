package tn.supcom.traceit.api.service;

import jakarta.ws.rs.NotFoundException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tn.supcom.traceit.api.authorization.OwnedResource;
import tn.supcom.traceit.api.authorization.Roles;
import tn.supcom.traceit.api.persistence.JpaCertificatStore;
import tn.supcom.traceit.api.persistence.entity.CertificatPropriete;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class CertificatServiceTest {

    private static final UUID CERTIFICAT_ID =
            UUID.randomUUID();

    private CertificatService service;

    private UUID receivedId;

    private CertificatPropriete expectedCertificat;

    private boolean rejectAccess;

    private int storeCalls;

    @BeforeEach
    void setUp() throws Exception {

        service = new CertificatService();

        receivedId = null;

        rejectAccess = false;

        storeCalls = 0;

        var constructor =
                CertificatPropriete.class
                        .getDeclaredConstructor();

        constructor.setAccessible(true);

        expectedCertificat =
                constructor.newInstance();

        service.certificatStore =
                new JpaCertificatStore() {

            @Override
            public CertificatPropriete findById(
                    UUID id) {

                storeCalls++;

                receivedId = id;

                if (rejectAccess) {
                    throw new NotFoundException();
                }

                return expectedCertificat;
            }
        };
    }

    private OwnedResource getAnnotation(
            String methodName) throws Exception {

        var method =
                CertificatService.class.getMethod(
                        methodName,
                        UUID.class
                );

        return method.getAnnotation(
                OwnedResource.class
        );
    }

    // ==========================================
    // W-04 : VERIFICATION
    // ==========================================

    @Test
    void verificationHasOwnedResourceAnnotation()
            throws Exception {

        assertNotNull(
                getAnnotation("findForVerification")
        );
    }

    @Test
    void verificationProtectsCertificateEntity()
            throws Exception {

        assertEquals(
                CertificatPropriete.class,
                getAnnotation("findForVerification")
                        .entity()
        );
    }

    @Test
    void verificationUsesFirstParameterAsId()
            throws Exception {

        assertEquals(
                0,
                getAnnotation("findForVerification")
                        .idParameter()
        );
    }

    @Test
    void verificationAllowsOnlyInvestigator()
            throws Exception {

        assertArrayEquals(
                new String[]{Roles.ENQUETEUR},
                getAnnotation("findForVerification")
                        .roles()
        );
    }

    @Test
    void verificationDelegatesToPersistence() {

        var result =
                service.findForVerification(
                        CERTIFICAT_ID
                );

        assertSame(expectedCertificat, result);

        assertEquals(CERTIFICAT_ID, receivedId);

        assertEquals(1, storeCalls);
    }

    @Test
    void verificationPropagatesNotFoundException() {

        rejectAccess = true;

        assertThrows(
                NotFoundException.class,
                () -> service.findForVerification(
                        CERTIFICAT_ID
                )
        );

        assertEquals(1, storeCalls);
    }

    // ==========================================
    // W-05 : DOWNLOAD
    // ==========================================

    @Test
    void downloadHasOwnedResourceAnnotation()
            throws Exception {

        assertNotNull(
                getAnnotation("findForDownload")
        );
    }

    @Test
    void downloadProtectsCertificateEntity()
            throws Exception {

        assertEquals(
                CertificatPropriete.class,
                getAnnotation("findForDownload")
                        .entity()
        );
    }

    @Test
    void downloadUsesFirstParameterAsId()
            throws Exception {

        assertEquals(
                0,
                getAnnotation("findForDownload")
                        .idParameter()
        );
    }

    @Test
    void downloadAllowsOnlyCreator()
            throws Exception {

        assertArrayEquals(
                new String[]{Roles.CREATEUR},
                getAnnotation("findForDownload")
                        .roles()
        );
    }

    @Test
    void downloadDelegatesToPersistence() {

        var result =
                service.findForDownload(
                        CERTIFICAT_ID
                );

        assertSame(expectedCertificat, result);

        assertEquals(CERTIFICAT_ID, receivedId);

        assertEquals(1, storeCalls);
    }

    @Test
    void downloadPropagatesNotFoundException() {

        rejectAccess = true;

        assertThrows(
                NotFoundException.class,
                () -> service.findForDownload(
                        CERTIFICAT_ID
                )
        );

        assertEquals(1, storeCalls);
    }
}
