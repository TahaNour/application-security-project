package tn.supcom.traceit.api.persistence.entity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class VisuelTest {

    @Test
    void creationGenereUnUuidV4() {
        Utilisateur utilisateur = Utilisateur.creer(Organisation.creer());

        Visuel visuel = Visuel.creer(utilisateur);

        assertNotNull(visuel.getId());
        assertEquals(4, visuel.getId().version());
    }

    @Test
    void deuxUtilisateursDeLaMemeOrganisationCreentDesVisuelsDistincts() {
        Organisation organisation = Organisation.creer();
        Utilisateur premier = Utilisateur.creer(organisation);
        Utilisateur second = Utilisateur.creer(organisation);

        Visuel premierVisuel = Visuel.creer(premier);
        Visuel secondVisuel = Visuel.creer(second);

        assertNotEquals(premierVisuel.getId(), secondVisuel.getId());
        assertEquals(organisation.getId(), premierVisuel.getOrganisationId());
        assertEquals(organisation.getId(), secondVisuel.getOrganisationId());
    }

    @Test
    void chaqueVisuelEstRattacheALaBonneOrganisation() {
        Organisation organisationA = Organisation.creer();
        Organisation organisationB = Organisation.creer();

        Visuel visuelA = Visuel.creer(Utilisateur.creer(organisationA));
        Visuel visuelB = Visuel.creer(Utilisateur.creer(organisationB));

        assertEquals(organisationA.getId(), visuelA.getOrganisationId());
        assertEquals(organisationB.getId(), visuelB.getOrganisationId());
        assertNotEquals(
                visuelA.getOrganisationId(),
                visuelB.getOrganisationId()
        );
    }

    @Test
    void refuseUnUtilisateurAbsent() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Visuel.creer(null)
        );
    }

    @Test
    void refuseUnUtilisateurSansOrganisation() {
        // Le constructeur protégé est accessible depuis le même paquet.
        Utilisateur sansOrganisation = new Utilisateur();

        assertThrows(
                IllegalArgumentException.class,
                () -> Visuel.creer(sansOrganisation)
        );
    }
}
