package tn.supcom.traceit.api.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import tn.supcom.traceit.api.authorization.OwnedResource;
import tn.supcom.traceit.api.authorization.Roles;
import tn.supcom.traceit.api.persistence.JpaCertificatStore;
import tn.supcom.traceit.api.persistence.entity.CertificatPropriete;

import java.util.UUID;

@ApplicationScoped
public class CertificatService {

    @Inject
    JpaCertificatStore certificatStore;

    @OwnedResource(
            entity = CertificatPropriete.class,
            idParameter = 0,
            roles = {Roles.ENQUETEUR}
    )
    public CertificatPropriete findForVerification(
            UUID id) {

        return certificatStore.findById(id);
    }

    @OwnedResource(
            entity = CertificatPropriete.class,
            idParameter = 0,
            roles = {Roles.CREATEUR}
    )
    public CertificatPropriete findForDownload(
            UUID id) {

        return certificatStore.findById(id);
    }
}
