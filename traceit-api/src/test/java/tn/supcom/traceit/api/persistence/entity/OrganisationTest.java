package tn.supcom.traceit.api.persistence.entity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.UUID;
import org.junit.jupiter.api.Test;

class OrganisationTest {

    @Test
    void creationGenereUnUuidV4() {
        UUID id = Organisation.creer().getId();

        assertNotNull(id);
        assertEquals(4, id.version());
    }

    @Test
    void identifiantResteStable() {
        Organisation organisation = Organisation.creer();
        UUID idInitial = organisation.getId();

        assertEquals(idInitial, organisation.getId());
    }

    @Test
    void deuxOrganisationsOntDesIdentifiantsDistincts() {
        Organisation premiere = Organisation.creer();
        Organisation seconde = Organisation.creer();

        assertNotEquals(premiere.getId(), seconde.getId());
    }
}
