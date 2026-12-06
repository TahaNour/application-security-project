package tn.supcom.traceit.api.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import tn.supcom.traceit.api.authorization.OwnedResource;
import tn.supcom.traceit.api.authorization.Roles;
import tn.supcom.traceit.api.persistence.JpaVisuelStore;
import tn.supcom.traceit.api.persistence.entity.Visuel;

import java.util.UUID;

@ApplicationScoped
public class VisuelService {

    @Inject
    JpaVisuelStore visuelStore;

    @OwnedResource(
            entity = Visuel.class,
            idParameter = 0,
            roles = {Roles.ENQUETEUR}
    )
    public Visuel findForVerification(UUID id) {

        return visuelStore.findById(id);
    }
}

