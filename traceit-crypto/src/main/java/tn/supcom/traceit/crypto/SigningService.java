package tn.supcom.traceit.crypto;

/** Ed25519 signatures (frozen contract, owner: C). */
public interface SigningService {
    byte[] sign(byte[] canonicalJson);
    boolean verify(byte[] data, byte[] sig, String kid);
}
