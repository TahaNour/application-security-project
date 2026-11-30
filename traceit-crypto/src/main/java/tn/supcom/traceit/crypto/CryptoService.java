package tn.supcom.traceit.crypto;

/**
 * Encryption at rest (frozen contract, owner: B).
 *
 * AES-256-GCM. The object id is bound to the ciphertext as additional
 * authenticated data (AAD), so a blob cannot be swapped with another one.
 */
public interface CryptoService {
    byte[] encrypt(byte[] plain, String objectId);
    byte[] decrypt(byte[] blob, String objectId);
}
