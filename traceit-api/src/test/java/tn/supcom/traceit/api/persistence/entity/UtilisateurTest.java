package tn.supcom.traceit.api.persistence.entity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class UtilisateurTest {

    @Test
    void creationGenereUnUuidV4() {
        Organisation organisation = Organisation.creer();

        Utilisateur utilisateur = Utilisateur.creer(organisation);

        assertNotNull(utilisateur.getId());
        assertEquals(4, utilisateur.getId().version());
    }

    @Test
    void deuxUtilisateursPeuventAppartenirALaMemeOrganisation() {
        Organisation organisation = Organisation.creer();

        Utilisateur premier = Utilisateur.creer(organisation);
        Utilisateur second = Utilisateur.creer(organisation);

        assertNotEquals(premier.getId(), second.getId());
        assertEquals(organisation.getId(), premier.getOrganisationId());
        assertEquals(organisation.getId(), second.getOrganisationId());
    }

    @Test
    void chaqueUtilisateurConserveIdDeSonOrganisation() {
        Organisation organisationA = Organisation.creer();
        Organisation organisationB = Organisation.creer();

        Utilisateur utilisateurA = Utilisateur.creer(organisationA);
        Utilisateur utilisateurB = Utilisateur.creer(organisationB);

        assertEquals(organisationA.getId(), utilisateurA.getOrganisationId());
        assertEquals(organisationB.getId(), utilisateurB.getOrganisationId());
        assertNotEquals(
                utilisateurA.getOrganisationId(),
                utilisateurB.getOrganisationId()
        );
    }

    @Test
    void refuseUneOrganisationAbsente() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Utilisateur.creer(null)
        );
    }

    @Test
    void refuseUneOrganisationSansIdentifiant() {
        // Le test est dans le même paquet et peut appeler le constructeur protégé.
        Organisation organisationSansId = new Organisation();

        assertThrows(
                IllegalArgumentException.class,
                () -> Utilisateur.creer(organisationSansId)
        );
    }
}
