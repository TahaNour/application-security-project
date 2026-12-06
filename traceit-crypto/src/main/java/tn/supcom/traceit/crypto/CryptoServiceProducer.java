package tn.supcom.traceit.crypto;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;

@ApplicationScoped
public class CryptoServiceProducer {

    @Inject
    KeyService keyService;

    @Produces
    @ApplicationScoped
    public CryptoService cryptoService() {

        return new AesGcmCryptoService(keyService);
    }
}
