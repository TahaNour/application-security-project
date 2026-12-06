package tn.supcom.traceit.api.persistence.entity;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class CertificatProprieteTest {

    private Visuel creerVisuel() {
        Organisation organisation = Organisation.creer();
        Utilisateur utilisateur = Utilisateur.creer(organisation);
        return Visuel.creer(utilisateur);
    }

    @Test
    void genereUnUuidV4EtReprendLeProprietaireDuVisuel() {
        Visuel visuel = creerVisuel();

        CertificatPropriete certificat = CertificatPropriete.creer(
                visuel, new byte[]{1, 2}, new byte[64]
        );

        assertEquals(4, certificat.getId().version());
        assertEquals(visuel.getId(), certificat.getVisualId());
        assertEquals(
                visuel.getOrganisationId(),
                certificat.getOrganisationId()
        );
    }

    @Test
    void conserveLesOctetsMalgreLaModificationDesTableaux() {
        byte[] contenu = {1, 2, 3};
        byte[] signature = new byte[64];
        signature[0] = 7;

        byte[] contenuAttendu = contenu.clone();
        byte[] signatureAttendue = signature.clone();

        CertificatPropriete certificat = CertificatPropriete.creer(
                creerVisuel(), contenu, signature
        );

        // Modifier les tableaux fournis à la création.
        contenu[0] = 9;
        signature[0] = 9;

        // Modifier aussi les tableaux renvoyés par les getters.
        certificat.getContenuSigne()[1] = 8;
        certificat.getSignature()[1] = 8;

        assertArrayEquals(contenuAttendu, certificat.getContenuSigne());
        assertArrayEquals(signatureAttendue, certificat.getSignature());
    }

    @Test
    void refuseUnVisuelAbsentOuIncomplet() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificatPropriete.creer(
                        null, new byte[]{1}, new byte[64]
                ));

        assertThrows(IllegalArgumentException.class,
                () -> CertificatPropriete.creer(
                        new Visuel(), new byte[]{1}, new byte[64]
                ));
    }

    @Test
    void refuseUnContenuAbsentOuVide() {
        Visuel visuel = creerVisuel();

        assertThrows(IllegalArgumentException.class,
                () -> CertificatPropriete.creer(
                        visuel, null, new byte[64]
                ));

        assertThrows(IllegalArgumentException.class,
                () -> CertificatPropriete.creer(
                        visuel, new byte[0], new byte[64]
                ));
    }

    @Test
    void refuseUneSignatureAbsenteOuDeMauvaiseLongueur() {
        Visuel visuel = creerVisuel();

        assertThrows(IllegalArgumentException.class,
                () -> CertificatPropriete.creer(
                        visuel, new byte[]{1}, null
                ));

        assertThrows(IllegalArgumentException.class,
                () -> CertificatPropriete.creer(
                        visuel, new byte[]{1}, new byte[63]
                ));

        assertThrows(IllegalArgumentException.class,
                () -> CertificatPropriete.creer(
                        visuel, new byte[]{1}, new byte[65]
                ));
    }
}
